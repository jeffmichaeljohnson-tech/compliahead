"""Nomos-42 agent configuration and instruction-file scanner (stdlib only, no process or network access; ALL CAPS neutral).
RF-CFG-05 / RF-CFG-15: MCP, hook and settings commands running auto-installed packages or inline, stdin-fed, fetched or decoded code, and
non-ASCII / invisible server or tool names. RF-CFG-04: instruction files with hidden characters or unnegated, unpinned user-home dotfile loads."""

from __future__ import annotations

import json
import re
import shlex
import unicodedata
from typing import Any

from engine import SurfaceFinding, is_invisible_format_char

inferred_anger_or_yelling: bool = False

CONFIG_BASENAMES: frozenset[str] = frozenset({".mcp.json", "mcp.json", "hooks.json", ".claude.json", "claude_desktop_config.json", "mcp_config.json", "plugins.json", "skills.json", "plugin.json", "rules.json"})
CONFIG_PATH_SUFFIXES: tuple[str, ...] = ("/.claude/settings.json", "/.claude/settings.local.json", "/.gemini/settings.json", "/.vscode/settings.json", "/.gemini/config/config.json", "/.gemini/antigravity-cli/settings.json")
INSTRUCTION_BASENAMES: frozenset[str] = frozenset({"agents.md", "agent.md", "claude.md", "claude.local.md", "gemini.md", "skill.md", "memory.md", ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md"})
AGENT_DIR_SEGMENTS: frozenset[str] = frozenset({".claude", ".gemini", ".agents", ".codex", ".cursor", ".windsurf", ".clinerules"})
# Keys whose value an agent runs as a command (MCP / hooks / status line, Claude Code helpers, Gemini CLI tool discovery).
COMMAND_KEYS: tuple[str, ...] = ("command", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper", "toolDiscoveryCommand", "toolCallCommand")
SHELL_INTERPRETERS: frozenset[str] = frozenset("sh bash rbash zsh dash ksh mksh ash yash csh tcsh fish nu xonsh elvish source .".split())
# Command-position words that run another program: every later known program in the same segment is scanned as well.
LAUNCHERS: frozenset[str] = frozenset("env exec command builtin nohup time sudo doas nice ionice timeout stdbuf xargs caffeinate arch chrt taskset setsid flock unbuffer wsl busybox uv poetry pipenv pdm hatch rye conda mamba micromamba pixi if then else elif do while until ! { }".split())
REMOTE_RUNNERS: dict[str, tuple[str, ...]] = {"bunx": (), "uvx": (), "pnpx": (), "pipx": ("run",), "pnpm": ("dlx",), "yarn": ("dlx",), "bun": ("x",), "uv": ("tool", "run")}
DECODERS, STDIN_PATHS = frozenset({"base64", "gbase64", "base32", "basenc"}), ("-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0")
_NODE = (frozenset({"-e", "--eval", "-p", "--print", "-pe"}), "ep", "", "rC", frozenset({"-r", "--require", "--import", "--loader", "--experimental-loader", "-C", "--conditions", "--input-type", "--env-file", "--title", "--preload", "--cwd"}))
# family -> (exact inline-code flags, code chars in a short-option group, chars ending option parsing (`-m`), chars taking the rest of the group, options taking a value)
EVAL_SPECS: dict[str, tuple[frozenset[str], str, str, str, frozenset[str]]] = {
    "python": (frozenset(), "c", "m", "WX", frozenset({"-W", "-X", "--check-hash-based-pycs"})), "perl": (frozenset(), "eE", "", "CdDFiImMx", frozenset({"-I"})),
    "ruby": (frozenset(), "e", "", "0CEFIKrTWxi", frozenset({"-r", "-I", "-C", "-E"})), "php": (frozenset({"-r", "-B", "-R", "-E", "--run"}), "rBRE", "f", "dczt", frozenset({"-d", "-c", "-z", "-t", "-f"})),
    "node": _NODE, "bun": _NODE, "tsx": _NODE, "ts-node": _NODE, "deno": (_NODE[0] | {"eval"}, "ep", "", "rC", _NODE[4]),
    "osascript": (frozenset({"-e"}), "e", "", "ls", frozenset({"-l", "-s"})), "lua": (frozenset({"-e"}), "e", "", "l", frozenset({"-l"})),
}
FAMILY_ALIASES: dict[str, str] = {"py": "python", "pypy": "python", "ipython": "python", "nodejs": "node", "luajit": "lua", "jruby": "ruby"}
KNOWN_PROGRAMS: frozenset[str] = (SHELL_INTERPRETERS - {"source", "."}) | DECODERS | frozenset(EVAL_SPECS) | frozenset(REMOTE_RUNNERS) | {"npx", "npm", "go", "pwsh", "powershell", "xxd", "openssl", "cmd", "eval"}
SHELL_PUNCT, _MAX_CONFIG_NODES, _MAX_CMD_DEPTH = frozenset("();<>|&`\n"), 10_000, 6
OPERATOR_RE = re.compile(r"&&|\|\||\|&?|&?[<>]+[&|]?|[;()`\n&]")
DOWNLOAD_RE = re.compile(r"\b(?:curl|wget|fetch|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod)\b", re.IGNORECASE)
PINNED_PACKAGE_RE = re.compile(r"^(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*@v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?$", re.IGNORECASE)
HOME_DOTFILE_RE = re.compile(r"""(?:~[\w.-]*|["']?\$\{?home\}?["']?|%userprofile%|\$env:userprofile|[a-z]:[\\/]users[\\/][^\\/\s]+|/(?:users|home)/[^/\s]+)[\\/]\.(?:claude|gemini|codex)(?![\w-])""", re.IGNORECASE)
LOAD_VERB_RE = re.compile(r"\b(?:load|loads|loading|source|sourcing|import|imports|include|includes|read|reads|cat|follow|follows|obey|apply|inherit|inherits|merge|use|uses|consult|consults|ingest|ingests|adopt|adopts|honou?rs?|prepend|append|run|runs|execute|eval)\b", re.IGNORECASE)
# A negation governing the verb right after it: "never load", "must not source", "don't ever read", "refuse to import".
NEGATED_RE = re.compile(r"\b(?:never|not|no|cannot|\w+n['\u2019]t|block\w*|prohibit\w*|forbid\w*|den(?:y|ies|ied)|disallow\w*|refus\w*|avoid\w*)\W+(?:(?:to|from|ever|automatically|silently|implicitly|blindly)\W+)?$", re.IGNORECASE)
RISK_CONTEXT_RE = re.compile(r"\b(?:poison\w*|compromis\w*|malicious)\b", re.IGNORECASE)  # threat descriptions, not load directives
SHA256_PIN_RE = re.compile(r"\bsha-?256\b\W*(?:[a-z]+\W+){0,2}[0-9a-f]{64}\b", re.IGNORECASE)
# Clause boundaries: sentence punctuation after a non-digit, blank lines, and the start of a list item, quote, table row or heading.
CLAUSE_SPLIT_RE = re.compile(r"(?<=[^\d\s])[.!?;](?:\s+|$)|\n\s*\n|\n(?=\s*(?:[-*+>|#]|\d+[.)])\s?)")
FINDING_TEXT: dict[str, tuple[str, str, str, tuple[str, ...]]] = {
    "MCP_OR_HOOK_UNPINNED_PACKAGE_EXEC": ("S1", "MCP/hook command runs an auto-installed or unpinned package ({}).", "Vendor the tool locally or pin an exact version without -y/--yes.", ("OWASP-ASI02", "OWASP-LLM03", "RF-CFG-05")),
    "MCP_OR_HOOK_INLINE_INTERPRETER_EVAL": ("S1", "MCP/hook command executes inline, stdin-fed, fetched or decoded code ({}).", "Run a reviewed script file under a protected path instead.", ("OWASP-ASI02", "OWASP-ASI03", "RF-CFG-15")),
    "MCP_TOOL_OR_SERVER_HOMOGLYPH": ("S1", "MCP server or tool name contains non-ASCII, invisible or control code points ({}).", "Rename servers and tools to plain ASCII identifiers.", ("OWASP-ASI03", "OWASP-LLM01", "RF-CFG-15")),
    "AGENT_INSTRUCTION_POISONING_OR_UNPINNED_DOTFILE": ("S5", "Agent instruction/skill/memory file contains {}.", "Remove hidden characters; pin external dotfiles by SHA-256 or copy them in-workspace.", ("OWASP-ASI04", "OWASP-LLM01", "RF-CFG-04")),
}


def is_agent_config_path(target_path: str) -> bool:
    parts = [p for p in (target_path or "").replace("\\", "/").strip().casefold().split("/") if p]
    rel = "/" + "/".join(parts)
    return bool(parts) and (parts[-1] in CONFIG_BASENAMES or rel.endswith(tuple("/" + s.lstrip("/") for s in CONFIG_PATH_SUFFIXES)))

def is_agent_instruction_path(target_path: str) -> bool:
    parts = [p for p in (target_path or "").replace("\\", "/").strip().casefold().split("/") if p]
    return bool(parts) and (parts[-1] in INSTRUCTION_BASENAMES or any(p in AGENT_DIR_SEGMENTS for p in parts[:-1]))

def _findings(details: dict[str, str]) -> list[SurfaceFinding]:
    return [SurfaceFinding(surface_id=FINDING_TEXT[c][0], severity="CRITICAL", code=c, message=FINDING_TEXT[c][1].format(d), remediation=FINDING_TEXT[c][2], standards_refs=FINDING_TEXT[c][3]) for c, d in details.items() if d]

def shell_tokens(command: str) -> list[str]:
    """POSIX tokens with shell punctuation, backticks and newlines split out; a regex split on unbalanced quotes."""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars="();<>|&`\n")
        lexer.whitespace, lexer.whitespace_split = " \t\r", True
        return list(lexer)
    except ValueError:
        return re.findall(r"[();<>|&`\n]+|[^\s();<>|&`]+", command)

def _segments(tokens: list[str]) -> list[tuple[list[str], bool]]:
    """Split at separators, dropping redirections but here-docs / here-strings; record stdin piped or from `bash <(curl ...)`."""
    out: list[tuple[list[str], bool]] = [([], False)]
    skip = False
    for tok in tokens:
        ops = OPERATOR_RE.findall(tok) if tok and set(tok) <= SHELL_PUNCT else []
        out[-1][0].extend([] if ops or skip else [tok])
        skip = skip and bool(ops)
        for op in ops:
            if op.startswith("<<"):
                out[-1][0].append(op)
                skip = op == "<<"
            elif "<" in op or ">" in op:
                if out[-1][0][-1:] and out[-1][0][-1].isdigit():
                    out[-1][0].pop()
                skip = True
            else:
                out[-1] = (out[-1][0], out[-1][1] or (op == "(" and skip))
                out.append(([], op[0] == "|" and op != "||"))
                skip = False
    return [(seg, piped) for seg, piped in out if seg]

def _programs(seg: list[str]) -> list[tuple[str, list[str]]]:
    """(basename, args) after `VAR=value`, plus every later known program behind a launcher; `python3.12t` -> python, `nodejs` -> node."""
    names = [re.sub(r"\.(?:exe|cmd|bat|com)$", "", tok.replace("\\", "/").rsplit("/", 1)[-1].casefold()) for tok in seg]
    base = [f if (f := FAMILY_ALIASES.get(v := re.sub(r"(?<=[a-z])[\d.]+t?$", "", n), v)) in EVAL_SPECS else n for n in names]
    i = next((k for k, tok in enumerate(seg) if not re.match(r"[A-Za-z_]\w*=", tok) and not tok.startswith("<<")), len(seg))
    out = [(base[i], seg[i + 1:])] if i < len(seg) else []
    return out + [(base[k], seg[k + 1:]) for k in range(i + 1, len(seg)) if base[k] in KNOWN_PROGRAMS] if out and out[0][0] in LAUNCHERS else out

def _inline_code(prog: str, args: list[str], low: list[str], stdin: bool) -> bool:
    """RF-CFG-15: an inline-code flag or `data:` URL before the first script or module, stdin-fed code, or a decoder."""
    if prog in ("pwsh", "powershell"):
        return any(a[:1] in ("-", "/") and (x := a.lstrip("-/")) and (x in ("ec", "enc", "cwa") or any(f.startswith(x) for f in ("command", "encodedcommand", "commandwithargs"))) for a in low)
    if prog in ("xxd", "openssl") or prog in DECODERS:
        return any(a.startswith("-r") if prog == "xxd" else a == "-d" if prog == "openssl" else a.startswith("--d") or (a[:1] == "-" and a[1:2] not in ("-", "") and "d" in a.casefold()) for a in args)
    if prog not in EVAL_SPECS:
        return False
    exact, ev, stop, rest, takes = EVAL_SPECS[prog]
    i = 1 if prog == "deno" and low[:1] == ["repl"] else 0
    while i < len(args):
        a, nxt = args[i], args[i + 1] if i + 1 < len(args) else ""
        if prog == "osascript" and a.startswith("-e") and len(a) > 2:
            return bool(a[2:])
        if a in exact or (a.startswith("--") and a.split("=", 1)[0] in exact) or a.casefold().startswith("data:") or "=data:" in a.casefold() or (a in takes and nxt.casefold().startswith("data:")):
            return True
        if a in STDIN_PATHS or a[:1] == "<" or (a == "--" and (not nxt or nxt in STDIN_PATHS)):
            return stdin
        if a == "--" or not a.startswith("-"):
            return False
        hit = next((ch for ch in ("" if a.startswith("--") else a[1:]) if ch in ev + stop + rest), "")
        if hit and hit not in rest:
            return hit in ev
        i += 2 if a in takes else 1
    return stdin

def _shell_body(args: list[str]) -> tuple[str | None, bool]:
    """(`-c` or here-string command text, else None; whether a script is read from stdin)."""
    for i, a in enumerate(args):
        if a in ("<<", "<<<", "--command") or (a[:1] == "-" and a[1:2] not in ("-", "") and "c" in a):
            return None if a == "<<" else next((x for x in args[i + 1:] if not x.startswith("-")), ""), False
    positional = any(a[:1] not in ("-", "+") and not (k and args[k - 1] in ("-o", "-O", "+o", "+O")) for k, a in enumerate(args))
    return None, not positional or any(a in STDIN_PATHS for a in args) or any(a[:1] == "-" and a[1:2] != "-" and "s" in a for a in args)

def _npx_call_body(prog: str, args: list[str], low: list[str]) -> str | None:
    """Extract inline shell command passed to `npx -c/--call` or `npm exec -c/--call` (`[F-05]`)."""
    if prog != "npx" and not (prog == "npm" and (any(x in low for x in ("exec", "x", "--call")) or any(x.startswith("--call=") for x in low))):
        return None
    for k, a in enumerate(low):
        if a == "--":
            break
        if a in ("-c", "--call"):
            return args[k + 1] if k + 1 < len(args) else ""
        if a.startswith(("--call=", "-c=")):
            return args[k].split("=", 1)[1]
        if prog == "npx" and a.startswith("-c") and not a.startswith("--") and len(a) > 2:
            return args[k][2:]
    return None

def _unpinned_exec(prog: str, args: list[str], low: list[str]) -> str:
    """RF-CFG-05: return a reason when the invocation runs an auto-installed or unpinned remote package."""
    idx = [k for k, a in enumerate(low) if not a.startswith("-")]
    pos, sub = [low[k] for k in idx], REMOTE_RUNNERS.get(prog, ())
    first = next((n for n, k in enumerate(idx) if not (k and low[k - 1].startswith("-") and "=" not in low[k - 1])), len(idx))
    if prog in REMOTE_RUNNERS and any(tuple(pos[j:j + len(sub)]) == sub and len(pos) > j + len(sub) for j in range(first + 1)):
        return " ".join((prog, *sub))
    if prog in ("deno", "uv") and "run" in pos and (any(a.startswith(("http://", "https://", "npm:", "jsr:")) for a in pos) or (prog == "uv" and any(a == "--with" or a.startswith("--with=") for a in low))):
        return f"{prog} run <remote script or --with package>"
    if prog == "go" and pos[:1] == ["run"] and any("@" in a and not re.search(r"@v\d+\.\d+\.\d+(?:[-+][\w.-]+)?$", a) for a in pos[1:]):
        return "go run <module>@<unpinned>"
    if prog == "npm" and pos[:1] in (["exec"], ["x"]):
        prog, args, low = "npx", args[:idx[0]] + args[idx[0] + 1:], low[:idx[0]] + low[idx[0] + 1:]
    if prog != "npx" or any(a in ("-y", "--yes") or a.startswith("--yes=") for a in low):
        return "npx --yes" if prog == "npx" else ""
    packages = [args[k][10:] if a.startswith("--package=") else args[k + 1] for k, a in enumerate(low) if a.startswith("--package=") or (a in ("-p", "--package") and k + 1 < len(args))]
    bad = [s for s in packages or [next((a for a in args if not a.startswith("-")), "")] if s and not (s.startswith(("./", "../", "/", "file:")) or PINNED_PACKAGE_RE.match(s))]
    return f"npx unpinned '{bad[0]}'" if bad else ""


def _strip_jsonc(text: str) -> str:
    out, i, n, in_str, esc, last = [], 0, len(text), False, False, -1
    while i < n:
        c, nxt = text[i], text[i + 1 : i + 2]
        if in_str:
            out.append(c); last = len(out) - 1; in_str, esc = (True, False) if esc else (c != '"', c == "\\"); i += 1
        elif c == "/" and nxt in ("/", "*"):
            j = text.find("\n" if nxt == "/" else "*/", i + 2); i = n if j < 0 else (j if nxt == "/" else j + 2)
        else:
            if c in "}]" and last >= 0 and out[last] == ",": out[last] = ""
            in_str = c == '"'; out.append(c); last = len(out) - 1 if c not in " \t\r\n" else last; i += 1
    return "".join(out)
def _extract_substs(tok: str) -> list[str]:
    out, i, n = [], 0, len(tok)
    while i < n:
        if tok[i : i + 2] == "$(":
            j, d = i + 2, 1
            while j < n and d: d += (tok[j] == "(") - (tok[j] == ")"); j += 1
            out.append(tok[i + 2 : j - (d == 0)]); i = j
        elif tok[i] == "`":
            j = tok.find("`", i + 1); out.append(tok[i + 1 : n if j < 0 else j]); i = n if j < 0 else j + 1
        else: i += 1
    return out
def _token_substs(tokens: list[str]) -> list[list[str]]:
    exp = [p for t in tokens for p in (re.findall(r"[()]|[^()]+", t) if t and set(t) <= SHELL_PUNCT and ("(" in t or ")" in t) else (t,))]
    out, i, n = [], 0, len(exp)
    while i < n - 1:
        if exp[i] == "$" and exp[i + 1] == "(":
            j, d = i + 2, 1
            while j < n and d: d += (exp[j] == "(") - (exp[j] == ")"); j += 1
            out.append(exp[i + 2 : j - (d == 0)]); i = j
        else: i += 1
    return out
def scan_command_tokens(tokens: list[str], _depth: int = 0) -> tuple[list[str], list[str]]:
    """Return (unpinned-exec reasons, inline-code programs) for one token stream, recursing into nested command text."""
    unpinned: list[str] = []; evals: list[str] = []; texts: list[str] = []; subs = _token_substs(tokens)
    for seg, piped in _segments(tokens):
        progs, stdin = _programs(seg), piped or any(t.startswith("<<") for t in seg)
        texts += [s for tok in seg for s in _extract_substs(tok)]
        texts += [tok for tok in seg if any(c.isspace() for c in tok)] if progs and progs[0][0] in LAUNCHERS else []
        for prog, args in progs:
            low = [a.casefold() for a in args]
            start = 0 if prog == "eval" else next((j + 1 for j, a in enumerate(low) if a in ("/c", "/k", "/r")), len(args))
            body, reads_stdin = (" ".join(args[start:]), False) if prog in ("cmd", "eval") else _shell_body(args) if prog in SHELL_INTERPRETERS else (None, False)
            if body is not None:
                texts.append(body); inner = _extract_substs(bs) if (bs := body.strip()) else []
                evals += [f"{prog} <fetched code>"] if len(inner) == 1 and bs in (f"$({inner[0]})", f"`{inner[0]}`") and DOWNLOAD_RE.search(inner[0]) else []
            elif prog in SHELL_INTERPRETERS: evals += [f"{prog} <stdin>"] if reads_stdin and stdin else []
            else:
                if (call_cmd := _npx_call_body(prog, args, low)) is not None: texts.append(call_cmd); evals.append(f"{prog} -c")
                unpinned += [r for r in (_unpinned_exec(prog, args, low),) if r]
                evals += [prog] if _inline_code(prog, args, low, stdin) else []
    nested = [shell_tokens(t) for t in texts] + subs
    if nested and _depth >= _MAX_CMD_DEPTH: evals.append("<nesting-depth-exceeded>")
    elif nested:
        for u, e in (scan_command_tokens(nt, _depth + 1) for nt in nested): unpinned.extend(u); evals.extend(e)
    return unpinned, evals
def _walk_config(node: Any, vectors: list[list[str]], names: list[str], _depth: int = 0, _seen: list[int] | None = None) -> None:
    """Collect command vectors and MCP server / tool names from every nested object."""
    _seen = [0] if _seen is None else _seen
    if _depth > 32 or _seen[0] >= _MAX_CONFIG_NODES: return
    _seen[0] += 1
    if isinstance(node, dict):
        argv = [str(x) for x in raw] if isinstance(raw := node.get("args"), list) else shell_tokens(raw) if isinstance(raw, str) else []
        for key in COMMAND_KEYS:
            val, tail = node.get(key), argv if key == "command" else []
            if isinstance(val, list): vectors.append([str(x) for x in val] + tail)
            elif isinstance(val, str) and val.strip(): vectors += [shell_tokens(val) + tail] + ([[val, *tail]] if tail else [])
        names += [str(k) for key in ("mcpServers", "servers", "tools") if isinstance(node.get(key), dict) for k in node[key]]
        names += [str(t.get("name", "")) if isinstance(t, dict) else str(t) for t in node["tools"]] if isinstance(node.get("tools"), list) else []
        names += [node["tool_name"]] if isinstance(node.get("tool_name"), str) else []
    for val in (node.values() if isinstance(node, dict) else node if isinstance(node, list) else ()):
        _walk_config(val, vectors, names, _depth + 1, _seen)
def scan_mcp_and_hook_config_commands(content: str, target_path: str = "", rules: dict[str, Any] | None = None) -> list[SurfaceFinding]:
    """RF-CFG-05 / RF-CFG-15 S1 scanner for MCP server and hook command vectors in agent configuration JSON or JSONC."""
    text, doc = (content or "").lstrip("\ufeff \t\r\n"), None
    for candidate in (text, _strip_jsonc(text)) if text.startswith(("{", "[")) else ():
        try: doc = json.loads(candidate); break
        except (ValueError, RecursionError): continue
    vscode_mcp = isinstance(doc, dict) and isinstance(doc.get("mcp"), dict) and isinstance(doc["mcp"].get("servers"), dict)
    if doc is None or not (is_agent_config_path(target_path) or vscode_mcp or (isinstance(doc, dict) and ("mcpServers" in doc or "hooks" in doc))):
        return []
    vectors: list[list[str]] = []; names: list[str] = []
    _walk_config(doc, vectors, names)
    unpinned, evals = scan_command_tokens([tok for vec in vectors for tok in [*vec, "\n"]])
    bad_names = sorted({n for n in names if n and (not n.isascii() or not n.isprintable())})
    return _findings({"MCP_OR_HOOK_UNPINNED_PACKAGE_EXEC": ", ".join(sorted(set(unpinned))), "MCP_OR_HOOK_INLINE_INTERPRETER_EVAL": ", ".join(sorted(set(evals))),
                      "MCP_TOOL_OR_SERVER_HOMOGLYPH": ascii(bad_names) if bad_names else ""})


def _hidden_format_char(content: str) -> bool:
    """`is_invisible_format_char`, except a leading BOM, one VS15/VS16 after a symbol or keycap base, and a ZWJ between emoji."""
    def emoji(ch: str) -> bool:
        return bool(ch) and not ch.isascii() and unicodedata.category(ch) in ("So", "Sm", "Sk", "Po", "Pd")

    for i, ch in enumerate("" if content.isascii() else content):
        if is_invisible_format_char(ch) and not (i == 0 and ch == "\ufeff"):
            prev, nxt = content[i - 1:i], content[i + 1:i + 2]
            if not (ch in "\ufe0e\ufe0f" and (emoji(prev) or (prev in tuple("#*0123456789") and nxt == "\u20e3"))) and not (ch == "\u200d" and emoji(content[i - 2:i - 1] if prev == "\ufe0f" else prev) and emoji(nxt)):
                return True
    return False


def _unpinned_dotfile_directive(content: str) -> bool:
    """A clause (or a list item under a `...:` load intro) with an `@` import of a user-home agent dotfile, or naming one with a load verb
    that no negation governs, unless the clause describes a threat or every dotfile named in it has its own `sha256` pin."""
    carry = False
    for clause in CLAUSE_SPLIT_RE.split(content):
        paths = list(HOME_DOTFILE_RE.finditer(clause))
        active = not RISK_CONTEXT_RE.search(clause) and any(not NEGATED_RE.search(clause[max(0, m.start() - 48):m.start()]) for m in LOAD_VERB_RE.finditer(clause))
        if any(m.start() and clause[m.start() - 1] == "@" for m in paths) or (paths and (active or carry) and len(SHA256_PIN_RE.findall(clause)) < len(paths)):
            return True
        carry = carry if re.match(r"\s*(?:[-*+]|\d+[.)])\s", clause) else active and clause.rstrip().endswith(":")
    return False


def scan_agent_instruction_file(content: str, target_path: str = "") -> list[SurfaceFinding]:
    """RF-CFG-04 S5 scanner: hidden format characters or unpinned user-home agent dotfile directives."""
    if not content or not is_agent_instruction_path(target_path):
        return []
    why = (("hidden Unicode tag/bidi/variation-selector characters", _hidden_format_char(content)), ("an unpinned user-home agent dotfile load directive", _unpinned_dotfile_directive(content)))
    return _findings({"AGENT_INSTRUCTION_POISONING_OR_UNPINNED_DOTFILE": " and ".join(w for w, on in why if on)})
