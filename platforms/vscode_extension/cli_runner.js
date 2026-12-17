"use strict";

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
const PYTHON_BASENAME_RE = /^python(?:3(?:\.\d+)?)?(?:\.exe)?$/i;
const CLI_BASENAME_RE = /^(?:compliahead|nomos)(?:\.exe)?$/i;

function isSafeString(val, maxLen) {
  if (typeof val !== "string" || val.length === 0 || val.length > maxLen) {
    return false;
  }
  for (let i = 0; i < val.length; i += 1) {
    const c = val.charCodeAt(i);
    if (
      c < 32 ||
      c === 127 ||
      (c >= 0x202a && c <= 0x202e) ||
      (c >= 0x2066 && c <= 0x2069) ||
      c === 0x200e ||
      c === 0x200f ||
      c === 0x061c
    ) {
      return false;
    }
  }
  return true;
}

function win32PythonCandidates() {
  const localAppData = process.env.LOCALAPPDATA || "";
  if (!isSafeString(localAppData, 512) || !(path.win32.isAbsolute(localAppData) || path.isAbsolute(localAppData))) {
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
    if (isSafeString(pinned, 512) && isAbs(pinned)) {
      out.push(pinned);
    }
  }
  if (!win) {
    return [...new Set(out.concat(POSIX_PYTHON_CANDIDATES))];
  }
  const winDir = (key) => {
    const v = envValue(source, key, plat);
    return isSafeString(v, 512) && WIN32_ABSOLUTE_RE.test(v) ? v : "";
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

function realpathNative(target) {
  return (fs.realpathSync.native || fs.realpathSync)(target);
}

function foldCase(target) {
  return process.platform === "darwin" || process.platform === "win32" ? target.toLowerCase() : target;
}

function isInsidePath(childReal, parentReal) {
  if (!childReal || !parentReal) {
    return false;
  }
  const child = foldCase(childReal);
  const parent = foldCase(parentReal);
  return child === parent || child.startsWith(parent.endsWith(path.sep) ? parent : parent + path.sep);
}

// A packaged .vsix sits under the user extensions folder, so `../..` is trusted only when it is a real checkout.
function trustedRepoRoot() {
  try {
    const real = realpathNative(path.resolve(__dirname, "..", ".."));
    const sentinel = fs.lstatSync(path.join(real, "governance"));
    return sentinel.isDirectory() && !sentinel.isSymbolicLink() ? real : "";
  } catch (_) {
    return "";
  }
}

function isInsideUntrustedWorkspace(resolved, workspaceRoot) {
  if (!workspaceRoot) {
    return false;
  }
  let wsReal = "";
  try {
    wsReal = realpathNative(workspaceRoot);
  } catch (_) {
    wsReal = path.resolve(workspaceRoot);
  }
  return wsReal !== trustedRepoRoot() && isInsidePath(resolved, wsReal);
}

// Resolves symlinks before inspecting the target so pipx and Homebrew shims remain usable.
function resolveVerifiedRealpath(candidatePath, basenameRegex, untrustedWorkspaceRoot) {
  try {
    if (!basenameRegex.test(path.basename(candidatePath))) {
      return "";
    }
    const resolved = realpathNative(candidatePath);
    const st = fs.lstatSync(resolved);
    if (!st.isFile() || !basenameRegex.test(path.basename(resolved))) {
      return "";
    }
    if (process.platform !== "win32" && ((st.mode & 0o002) !== 0 || (st.uid !== 0 && st.uid !== process.getuid()))) {
      return "";
    }
    return isInsideUntrustedWorkspace(resolved, untrustedWorkspaceRoot) ? "" : resolved;
  } catch (_) {
    return "";
  }
}

function resolveFromPath(exeNames, basenameRegex, workspaceFolder) {
  const names = Array.isArray(exeNames) ? exeNames : [exeNames];
  for (const dir of String(process.env.PATH || "").split(path.delimiter)) {
    if (!dir || !path.isAbsolute(dir)) {
      continue;
    }
    for (const exe of names) {
      const resolved = resolveVerifiedRealpath(path.join(dir, exe), basenameRegex, workspaceFolder);
      if (resolved) {
        return resolved;
      }
    }
  }
  return "";
}

// Bare names are looked up in absolute PATH entries only; each hit passes the same realpath and owner checks.
function resolvePythonBinary(configuredPath, workspaceFolder) {
  for (const candidate of buildPythonCandidates(configuredPath, process.platform, process.env)) {
    const bare = !candidate.includes("/") && !candidate.includes("\\");
    const exe = process.platform === "win32" ? `${candidate}.exe` : candidate;
    const real = bare
      ? resolveFromPath([exe], PYTHON_BASENAME_RE, workspaceFolder)
      : resolveVerifiedRealpath(candidate, PYTHON_BASENAME_RE, workspaceFolder);
    if (real) {
      return real;
    }
  }
  return "";
}

function resolveCliBinary(workspaceFolder) {
  for (const pinnedCli of [process.env.COMPLIAHEAD_CLI_PATH || "", process.env.NOMOS_CLI_PATH || ""]) {
    if (isSafeString(pinnedCli, 512) && path.isAbsolute(pinnedCli)) {
      const realPinned = resolveVerifiedRealpath(pinnedCli, CLI_BASENAME_RE, workspaceFolder);
      if (realPinned) {
        return realPinned;
      }
    }
  }
  const repo = trustedRepoRoot();
  if (repo) {
    for (const scriptName of ["compliahead", "nomos"]) {
      const bundled = resolveVerifiedRealpath(path.join(repo, scriptName), CLI_BASENAME_RE, workspaceFolder);
      if (bundled) {
        return bundled;
      }
    }
  }
  const primary = process.platform === "win32" ? ["compliahead.exe"] : ["compliahead"];
  const legacy = process.platform === "win32" ? ["nomos.exe"] : ["nomos"];
  return (
    resolveFromPath(primary, CLI_BASENAME_RE, workspaceFolder) ||
    resolveFromPath(legacy, CLI_BASENAME_RE, workspaceFolder)
  );
}

function isDirectlyExecutable(cliBin) {
  if (/\.exe$/i.test(cliBin)) {
    return true;
  }
  if (process.platform === "win32" || path.dirname(cliBin) === trustedRepoRoot()) {
    return false;
  }
  try {
    fs.accessSync(cliBin, fs.constants.X_OK);
    return true;
  } catch (_) {
    return false;
  }
}

// Native `.exe` shims and installed console scripts run directly; `python -I` reads only the repo wrapper.
function buildCliInvocation(configuredPython, workspaceFolder) {
  const cliBin = resolveCliBinary(workspaceFolder);
  if (!cliBin) {
    return null;
  }
  if (isDirectlyExecutable(cliBin)) {
    return { file: cliBin, prefixArgs: [] };
  }
  const pyBin = resolvePythonBinary(configuredPython, workspaceFolder);
  return pyBin ? { file: pyBin, prefixArgs: ["-I", cliBin] } : null;
}

module.exports = {
  isSafeString,
  win32PythonCandidates,
  buildPythonCandidates,
  isInsidePath,
  trustedRepoRoot,
  resolvePythonBinary,
  resolveCliBinary,
  buildCliInvocation,
};
