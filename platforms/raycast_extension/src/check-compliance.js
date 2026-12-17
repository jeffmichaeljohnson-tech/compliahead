"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");

const PYTHON_CANDIDATES = [
  "/opt/homebrew/bin/python3",
  "/usr/local/bin/python3",
  "/usr/bin/python3",
  "C:\\Python313\\python.exe",
  "C:\\Python312\\python.exe",
  "C:\\Python311\\python.exe",
];
const WIN32_PYTHON_VERSIONS = ["314", "313", "312", "311"];
const POSIX_PYTHON_CANDIDATES = ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3", "python3"];
const WIN32_ABSOLUTE_RE = /^(?:[A-Za-z]:[\\/]|\\\\[^\\/])/;
const EXEC_TIMEOUT_MS = 15000;
const EXEC_MAX_BUFFER_BYTES = 1048576;
const PYTHON_BASENAME_RE = /^python(?:3(?:\.\d+)?)?(?:\.exe)?$/i;
const CLI_BASENAME_RE = /^(?:compliahead|nomos)(?:\.exe)?$/i;

function isValidInputString(value, maxLen) {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLen) {
    return false;
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (
      code < 32 ||
      code === 127 ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0x200e ||
      code === 0x200f ||
      code === 0x061c
    ) {
      return false;
    }
  }
  return true;
}

function win32PythonCandidates() {
  const localAppData = process.env.LOCALAPPDATA || "";
  if (!isValidInputString(localAppData, 512) || !(path.win32.isAbsolute(localAppData) || path.isAbsolute(localAppData))) {
    return PYTHON_CANDIDATES.slice();
  }
  const joiner = /^[A-Za-z]:[\\/]/.test(localAppData) || localAppData.startsWith("\\\\") ? path.win32.join : path.join;
  const perUser = ["Python313", "Python312", "Python311"].map((ver) =>
    joiner(localAppData, "Programs", "Python", ver, "python.exe")
  );
  return PYTHON_CANDIDATES.concat(perUser);
}

// Windows environment names are case-insensitive; a plain object passed in by a caller is not.
function envValue(env, key, platform) {
  const src = env && typeof env === "object" ? env : {};
  if (platform !== "win32") {
    return src[key];
  }
  const hit = Object.keys(src).find((k) => k.toUpperCase() === key.toUpperCase());
  return hit === undefined ? undefined : src[hit];
}

// Pure: reads no files. Every entry is one binary path or bare name, later run with `shell: false` (never `py -3`).
function buildPythonCandidates(configured, platform, env) {
  const plat = typeof platform === "string" && platform ? platform : process.platform;
  const source = env === undefined ? process.env : env;
  const win = plat === "win32";
  const isAbs = (p) => (win ? WIN32_ABSOLUTE_RE.test(p) : p.startsWith("/"));
  const out = [];
  for (const pinned of [configured, envValue(source, "COMPLIAHEAD_PYTHON", plat), envValue(source, "NOMOS_PYTHON", plat)]) {
    if (isValidInputString(pinned, 512) && isAbs(pinned)) {
      out.push(pinned);
    }
  }
  if (!win) {
    return [...new Set(out.concat(POSIX_PYTHON_CANDIDATES))];
  }
  const winDir = (key) => {
    const v = envValue(source, key, plat);
    return isValidInputString(v, 512) && WIN32_ABSOLUTE_RE.test(v) ? v : "";
  };
  const local = winDir("LOCALAPPDATA");
  const programFiles = winDir("ProgramFiles");
  if (local) {
    out.push(...WIN32_PYTHON_VERSIONS.map((ver) => path.win32.join(local, "Programs", "Python", `Python${ver}`, "python.exe")));
  }
  if (programFiles) {
    out.push(...WIN32_PYTHON_VERSIONS.map((ver) => path.win32.join(programFiles, `Python${ver}`, "python.exe")));
  }
  out.push(...WIN32_PYTHON_VERSIONS.slice(0, 3).map((ver) => `C:\\Python${ver}\\python.exe`));
  return [...new Set(out.concat(["python", "python3"]))];
}

function isRealDirectoryNonSymlink(dirPath) {
  try {
    const st = fs.lstatSync(dirPath);
    return st.isDirectory() && !st.isSymbolicLink();
  } catch (_) {
    return false;
  }
}

function realpathNative(target) {
  return (fs.realpathSync.native || fs.realpathSync)(target);
}

function isInsidePath(childReal, parentReal) {
  if (!childReal || !parentReal) {
    return false;
  }
  const fold = (p) => (process.platform === "darwin" || process.platform === "win32" ? p.toLowerCase() : p);
  const child = fold(childReal);
  const parent = fold(parentReal);
  return child === parent || child.startsWith(parent.endsWith(path.sep) ? parent : parent + path.sep);
}

// A packaged Raycast bundle has no monorepo above it, so `../../..` is trusted only when it is a real checkout.
function trustedRepoRoot() {
  try {
    const real = realpathNative(path.resolve(__dirname, "..", "..", ".."));
    const sentinel = fs.lstatSync(path.join(real, "governance"));
    return sentinel.isDirectory() && !sentinel.isSymbolicLink() ? real : "";
  } catch (_) {
    return "";
  }
}

// Resolves symlinks before inspecting the target so pipx and Homebrew shims remain usable.
function resolveVerifiedRealpath(filePath, basenameRegex, untrustedRoot) {
  try {
    if (!basenameRegex.test(path.basename(filePath))) {
      return "";
    }
    const resolved = realpathNative(filePath);
    const st = fs.lstatSync(resolved);
    if (!st.isFile() || !basenameRegex.test(path.basename(resolved))) {
      return "";
    }
    if (process.platform !== "win32" && ((st.mode & 0o002) !== 0 || (st.uid !== 0 && st.uid !== process.getuid()))) {
      return "";
    }
    if (untrustedRoot) {
      let wsReal = "";
      try {
        wsReal = realpathNative(untrustedRoot);
      } catch (_) {
        wsReal = path.resolve(untrustedRoot);
      }
      if (wsReal !== trustedRepoRoot() && isInsidePath(resolved, wsReal)) {
        return "";
      }
    }
    return resolved;
  } catch (_) {
    return "";
  }
}

function resolveFromPath(exeNames, basenameRegex, untrustedRoot) {
  const names = Array.isArray(exeNames) ? exeNames : [exeNames];
  for (const dir of String(process.env.PATH || "").split(path.delimiter)) {
    if (!dir || !path.isAbsolute(dir)) {
      continue;
    }
    for (const exe of names) {
      const resolved = resolveVerifiedRealpath(path.join(dir, exe), basenameRegex, untrustedRoot);
      if (resolved) {
        return resolved;
      }
    }
  }
  return "";
}

// Bare names are looked up in absolute PATH entries only; each hit passes the same realpath and owner checks.
function resolvePython(untrustedRoot, configuredPython) {
  for (const candidate of buildPythonCandidates(configuredPython || "", process.platform, process.env)) {
    const bare = !candidate.includes("/") && !candidate.includes("\\");
    const exe = process.platform === "win32" ? `${candidate}.exe` : candidate;
    const real = bare
      ? resolveFromPath([exe], PYTHON_BASENAME_RE, untrustedRoot)
      : resolveVerifiedRealpath(candidate, PYTHON_BASENAME_RE, untrustedRoot);
    if (real) {
      return real;
    }
  }
  return "";
}

function resolveCli(untrustedRoot) {
  for (const pinnedCli of [process.env.COMPLIAHEAD_CLI_PATH || "", process.env.NOMOS_CLI_PATH || ""]) {
    if (isValidInputString(pinnedCli, 512) && path.isAbsolute(pinnedCli)) {
      const realPinned = resolveVerifiedRealpath(pinnedCli, CLI_BASENAME_RE, untrustedRoot);
      if (realPinned) {
        return realPinned;
      }
    }
  }
  const repo = trustedRepoRoot();
  if (repo) {
    for (const scriptName of ["compliahead", "nomos"]) {
      const bundled = resolveVerifiedRealpath(path.join(repo, scriptName), CLI_BASENAME_RE, untrustedRoot);
      if (bundled) {
        return bundled;
      }
    }
  }
  const primary = process.platform === "win32" ? ["compliahead.exe"] : ["compliahead"];
  const legacy = process.platform === "win32" ? ["nomos.exe"] : ["nomos"];
  return (
    resolveFromPath(primary, CLI_BASENAME_RE, untrustedRoot) ||
    resolveFromPath(legacy, CLI_BASENAME_RE, untrustedRoot)
  );
}

// Native `.exe` shims and installed console scripts run directly; `python -I` reads only the repo wrapper.
function buildCliInvocation(untrustedRoot) {
  const cli = resolveCli(untrustedRoot);
  if (!cli) {
    return null;
  }
  let direct = /\.exe$/i.test(cli);
  if (!direct && process.platform !== "win32" && path.dirname(cli) !== trustedRepoRoot()) {
    try {
      fs.accessSync(cli, fs.constants.X_OK);
      direct = true;
    } catch (_) {
      direct = false;
    }
  }
  if (direct) {
    return { file: cli, prefixArgs: [] };
  }
  const py = resolvePython(untrustedRoot);
  return py ? { file: py, prefixArgs: ["-I", cli] } : null;
}

function buildCleanEnv(resolvedRoot) {
  const clean = {
    PATH: process.env.PATH || "/usr/bin:/bin:/usr/sbin:/sbin",
    HOME: process.env.HOME || "",
    LANG: process.env.LANG || "C.UTF-8",
    PYTHONSAFEPATH: "1",
    PYTHONNOUSERSITE: "1",
    PYTHONUTF8: "1",
    COMPLIAHEAD_ROOT: resolvedRoot,
  };
  for (const envKey of ["USERPROFILE", "LOCALAPPDATA", "XDG_DATA_HOME", "SYSTEMROOT", "SystemRoot", "COMSPEC"]) {
    if (isValidInputString(process.env[envKey], 512)) {
      clean[envKey] = process.env[envKey];
    }
  }
  return clean;
}

function execCliJson(root, subArgs) {
  return new Promise((resolve) => {
    if (!isValidInputString(root, 4096) || !Array.isArray(subArgs)) {
      resolve({ ok: false, data: null, error: "INVALID_WORKSPACE_OR_ARGUMENTS" });
      return;
    }
    const resolvedRoot = path.resolve(root);
    if (!isRealDirectoryNonSymlink(resolvedRoot)) {
      resolve({ ok: false, data: null, error: "INVALID_OR_SYMLINK_WORKSPACE_DIRECTORY" });
      return;
    }
    for (const item of subArgs) {
      if (typeof item !== "string" || item.includes("\0") || item.length > 4096) {
        resolve({ ok: false, data: null, error: "INVALID_SUBCOMMAND_ARGUMENT" });
        return;
      }
    }
    const invocation = buildCliInvocation(resolvedRoot);
    if (!invocation) {
      resolve({ ok: false, data: null, error: "MISSING_TRUSTED_PYTHON_OR_CLI_BINARY" });
      return;
    }
    childProcess.execFile(
      invocation.file,
      [...invocation.prefixArgs, ...subArgs],
      {
        cwd: resolvedRoot,
        env: buildCleanEnv(resolvedRoot),
        shell: false,
        timeout: EXEC_TIMEOUT_MS,
        maxBuffer: EXEC_MAX_BUFFER_BYTES,
        windowsHide: true,
      },
      (err, stdout, stderr) => {
        const rawJson = String(stdout || "").trim() || String(stderr || "").trim() || "{}";
        let data = null;
        try {
          data = JSON.parse(rawJson);
        } catch (_) {
          data = { raw_stdout: String(stdout || ""), raw_stderr: String(stderr || "") };
        }
        resolve({
          ok: !err,
          data,
          error: err ? String(stderr || err.message) : null,
        });
      }
    );
  });
}

async function runComplianceScan(targetPath, workspaceRoot) {
  const root = path.resolve(workspaceRoot || process.cwd());
  const target = targetPath === undefined || targetPath === null || targetPath === "" ? "." : targetPath;
  if (!isValidInputString(target, 4096)) {
    return { success: false, data: null, error: "INVALID_TARGET_PATH" };
  }
  const resolvedTarget = path.resolve(root, target);
  if (resolvedTarget !== root && !resolvedTarget.startsWith(root + path.sep)) {
    return { success: false, data: null, error: "TARGET_ESCAPES_WORKSPACE_ROOT" };
  }
  try {
    if (fs.existsSync(resolvedTarget) && fs.existsSync(root)) {
      if (!isInsidePath(realpathNative(resolvedTarget), realpathNative(root))) {
        return { success: false, data: null, error: "TARGET_ESCAPES_WORKSPACE_ROOT" };
      }
    }
  } catch (_) {
    return { success: false, data: null, error: "TARGET_ESCAPES_WORKSPACE_ROOT" };
  }
  const res = await execCliJson(root, ["scan", "--", resolvedTarget]);
  return { success: res.ok, data: res.data, error: res.error };
}

async function checkComplianceGaps(workspaceRoot) {
  const root = path.resolve(workspaceRoot || process.cwd());
  const res = await execCliJson(root, ["publish-check"]);
  return { ready: res.ok, data: res.data, error: res.error };
}

function CheckComplianceCommand() {
  try {
    // eslint-disable-next-line global-require
    const raycastApi = require("@raycast/api");
    if (raycastApi && raycastApi.Detail) {
      return {
        type: raycastApi.Detail,
        props: { markdown: "# CompliAhead Compliance Gate\nUse Raycast AI `@compliahead` or `Open Compliance Studio`." },
      };
    }
  } catch (_) {
    // Executed outside Raycast host environment
  }
  return { view: "CompliAhead Compliance Gate" };
}

module.exports = {
  default: CheckComplianceCommand,
  CheckComplianceCommand,
  runComplianceScan,
  checkComplianceGaps,
  execCliJson,
  resolvePython,
  resolveCli,
  buildCliInvocation,
  win32PythonCandidates,
  buildPythonCandidates,
  buildCleanEnv,
  isInsidePath,
  trustedRepoRoot,
  isValidInputString,
};
