"""
CompliAhead shell command parser for the publishing command detector.

Normalizes ANSI-C quoting, splits control operators outside quotes, and unwraps subshells, shells,
interpreter inline code, runner wrappers, pipe-to-shell, herestrings, and find -exec into argv segments.
"""

from __future__ import annotations

import codecs
import re
import shlex
from pathlib import Path

RUNNER_WRAPPERS: frozenset[str] = frozenset(
    {"npx", "pnpx", "bunx", "uvx", "command", "nohup", "env", "sudo", "exec", "nice", "time", "timeout", "stdbuf", "xargs"}
)
WRAPPER_ARG_FLAGS: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "--unset", "-C", "--chdir"}),
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-C", "-D", "-R", "-T", "-h", "-p"}),
    "npx": frozenset({"-p", "--package"}),
    "npm": frozenset({"--package"}),
    "pnpx": frozenset({"-p", "--package"}),
    "uvx": frozenset({"--from", "-p", "--python", "--with"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}),
    "xargs": frozenset({"-I", "-n", "-P", "-L", "-s", "-d", "-E", "-a"}),
}
SHELL_BINARIES: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
PYTHON_BINARIES_RE: re.Pattern[str] = re.compile(r"^python(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.I)

TWO_TOKEN_RUNNER_WRAPPERS: dict[str, frozenset[str]] = {
    "pnpm": frozenset({"dlx", "exec"}),
    "yarn": frozenset({"dlx", "exec"}),
    "npm": frozenset({"exec"}),
    "bun": frozenset({"x"}),
}
INLINE_CODE_FLAGS: dict[str, frozenset[str]] = {
    "node": frozenset({"-e", "--eval", "-p", "--print"}),
    "perl": frozenset({"-e"}),
    "ruby": frozenset({"-e"}),
    "pwsh": frozenset({"-c", "-command"}),
    "powershell": frozenset({"-c", "-command"}),
}
GIT_GLOBAL_ARG_FLAGS: frozenset[str] = frozenset({"-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--exec-path"})
GIT_PUBLISH_SUBCOMMANDS: frozenset[str] = frozenset({"push", "send-pack"})
FIND_EXEC_FLAGS: frozenset[str] = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_ANSI_C_QUOTE_RE: re.Pattern[str] = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_CODE_LITERAL_RE: re.Pattern[str] = re.compile(r"""'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)\"""")


def _extract_subshell_expressions(command_line: str) -> list[str]:
    """Iteratively peel innermost `$(...)` and backtick subshells up to depth 6."""
    extracted: list[str] = [command_line]
    cursor = command_line
    for _ in range(6):
        found_any = False
        for match in re.finditer(r"\$\(([^()]+)\)", cursor):
            extracted.append(match.group(1))
            found_any = True
        cursor = re.sub(r"\$\(([^()]+)\)", " ", cursor)
        for match in re.finditer(r"`([^`]+)`", cursor):
            extracted.append(match.group(1))
            found_any = True
        cursor = re.sub(r"`([^`]+)`", " ", cursor)
        if not found_any:
            break
    if cursor.strip() and cursor not in extracted:
        extracted.append(cursor)
    return extracted


def _normalize_ansi_c_quotes(command_line: str) -> str:
    def _decode(match: re.Match[str]) -> str:
        try:
            return shlex.quote(codecs.decode(match.group(1), "unicode_escape"))
        except (UnicodeDecodeError, ValueError):
            return shlex.quote(match.group(1))

    return _ANSI_C_QUOTE_RE.sub(_decode, command_line)


def _split_unquoted_segments(expr: str) -> list[str]:
    """Split on shell control operators that sit outside quotes and backslash escapes."""
    segments: list[str] = []
    current: list[str] = []
    quote = ""
    idx = 0
    while idx < len(expr):
        ch = expr[idx]
        if ch == "\\" and quote != "'" and idx + 1 < len(expr):
            current.append(expr[idx : idx + 2])
            idx += 2
            continue
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch in ";|\n" or (ch == "&" and expr[idx - 1 : idx] != ">" and expr[idx + 1 : idx + 2] != ">"):
            segments.append("".join(current))
            current = []
            idx += 2 if expr[idx + 1 : idx + 2] == ch else 1
            continue
        current.append(ch)
        idx += 1
    segments.append("".join(current))
    return segments


def _inline_code_exprs(code: str) -> list[str]:
    """Expose string literals in interpreter code, singly and as argv-style joined runs."""
    literals = [a or b for a, b in _CODE_LITERAL_RE.findall(code)][:64]
    return literals + [" ".join(literals[i:]) for i in range(len(literals))]


def _inline_code_args(head: str, tokens: list[str]) -> list[str]:
    flags = frozenset({"-c"}) if PYTHON_BINARIES_RE.match(head) else INLINE_CODE_FLAGS.get(head.removesuffix(".exe"), frozenset())
    letters = {f[1] for f in flags if len(f) == 2}
    out: list[str] = []
    for i in range(1, len(tokens) - 1):
        tok = tokens[i].lower()
        if tok in flags or (tok.startswith("-") and not tok.startswith("--") and len(tok) > 2 and tok[-1] in letters):
            out.append(tokens[i + 1])
    return out


def _is_git_publish(rest: list[str]) -> bool:
    idx = 0
    while idx < len(rest):
        tok = rest[idx]
        if not tok.startswith("-"):
            return tok in GIT_PUBLISH_SUBCOMMANDS
        if tok == "-c" and idx + 1 < len(rest) and rest[idx + 1].startswith("alias.") and "push" in rest[idx + 1]:
            return True
        idx += 2 if tok in GIT_GLOBAL_ARG_FLAGS else 1
    return False


def _consume_wrapper_flags(wrapper: str, tokens: list[str], nested_exprs: list[str]) -> None:
    arg_flags = WRAPPER_ARG_FLAGS.get(wrapper, frozenset())
    while tokens:
        tok = tokens[0]
        if tok == "--":
            tokens.pop(0)
            break
        if wrapper == "env" and "=" in tok and not tok.startswith("-"):
            tokens.pop(0)
            continue
        if wrapper == "env" and tok in ("-S", "--split-string"):
            tokens.pop(0)
            if tokens:
                nested_exprs.append(tokens.pop(0))
            continue
        if wrapper in ("npx", "npm") and tok in ("-c", "--call"):
            tokens.pop(0)
            if tokens:
                nested_exprs.append(tokens.pop(0))
            continue
        if tok.startswith("-"):
            tokens.pop(0)
            if tok in arg_flags and tokens:
                tokens.pop(0)
            continue
        break
    if wrapper == "timeout" and tokens:
        tokens.pop(0)


def _split_shell_segments(command_line: str, _depth: int = 0) -> list[list[str]]:
    if _depth > 5 or not command_line:
        return []
    segments: list[list[str]] = []
    nested_exprs: list[str] = []
    for expr in _extract_subshell_expressions(_normalize_ansi_c_quotes(command_line)):
        prior_args: list[str] = []
        for raw_seg in _split_unquoted_segments(expr):
            cleaned_seg = raw_seg.strip().lstrip("({").rstrip(")}").strip()
            if not cleaned_seg:
                continue
            try:
                tokens = shlex.split(cleaned_seg)
            except ValueError:
                tokens = cleaned_seg.split()
            raw_tokens = tokens
            tokens = [t if t == "{}" else t.lstrip("({").rstrip(")}") for t in tokens if t == "{}" or t.lstrip("({").rstrip(")}")]
            piped_args, prior_args = prior_args, tokens[1:]
            if tokens and Path(tokens[0]).name.lower() == "find":
                for idx_f, tok_f in enumerate(raw_tokens):
                    if tok_f in FIND_EXEC_FLAGS:
                        nested_exprs.append(shlex.join([t for t in raw_tokens[idx_f + 1 :] if t not in (";", "+", "{}")]))
            while tokens:
                head_name = Path(tokens[0]).name
                head_low = head_name.lower()
                if "=" in tokens[0] and not tokens[0].startswith("-"):
                    tokens.pop(0)
                    continue
                if head_low == "eval":
                    tokens.pop(0)
                    if tokens:
                        nested_exprs.append(" ".join(tokens))
                    tokens = []
                    break
                if head_low in SHELL_BINARIES:
                    tokens.pop(0)
                    if piped_args and all(t.startswith("-") for t in tokens):
                        nested_exprs.append(" ".join(piped_args).replace("\\n", "\n"))
                    while tokens:
                        st_tok = tokens.pop(0)
                        if st_tok == "<<<" and tokens:
                            nested_exprs.append(tokens.pop(0))
                        elif st_tok.startswith("<<<"):
                            nested_exprs.append(st_tok[3:])
                        elif st_tok.startswith("-") and not st_tok.startswith("--") and "c" in st_tok[1:]:
                            if tokens:
                                nested_exprs.append(tokens.pop(0))
                            break
                    tokens = []
                    break
                for code_arg in _inline_code_args(head_low, tokens):
                    nested_exprs.extend(_inline_code_exprs(code_arg))
                if PYTHON_BINARIES_RE.match(head_low):
                    idx_m = next((i for i, t in enumerate(tokens[1:], start=1) if t == "-m"), -1)
                    if idx_m != -1 and idx_m + 1 < len(tokens):
                        tokens = tokens[idx_m + 1 :]
                        continue
                if head_low in RUNNER_WRAPPERS:
                    tokens.pop(0)
                    _consume_wrapper_flags(head_low, tokens, nested_exprs)
                    continue
                if (
                    len(tokens) >= 2
                    and head_low in TWO_TOKEN_RUNNER_WRAPPERS
                    and tokens[1].lower() in TWO_TOKEN_RUNNER_WRAPPERS[head_low]
                ):
                    tokens = tokens[2:]
                    _consume_wrapper_flags(head_low, tokens, nested_exprs)
                    continue
                break
            if tokens:
                tokens[0] = Path(tokens[0]).name
                segments.append(tokens)
    for sub_cmd in nested_exprs:
        segments.extend(_split_shell_segments(sub_cmd, _depth=_depth + 1))
    return segments
