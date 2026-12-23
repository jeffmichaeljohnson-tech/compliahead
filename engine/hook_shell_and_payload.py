"""Nomos-42 Shared Pre-Tool Shell Lexer, Write-Target Resolver & Post-Edit Reconstructor (`engine/hook_shell_and_payload.py`)."""
from __future__ import annotations
import dataclasses, glob, itertools, json, os, re  # noqa: E401
from pathlib import Path
from typing import Any
from engine import WORKSPACE_ROOT
from engine.agent_config_scanner import is_agent_config_path, is_agent_instruction_path
from engine.integrity_ledger import IMMUTABLE_PROTECTED_PREFIXES
from engine.ledger_verify import is_immutable_protected_path

inferred_anger_or_yelling: bool = False
EDIT_TOOLS: frozenset[str] = frozenset("edit edit_file multiedit replace_file_content multi_replace_file_content apply_patch".split())
FULL_WRITE_TOOLS: frozenset[str] = frozenset("write write_file write_to_file".split())
WRITE_TOOLS: frozenset[str] = EDIT_TOOLS | FULL_WRITE_TOOLS | {"notebookedit"}
DATA_PROTECTED_PREFIXES: tuple[str, ...] = (".nomos42_data/",)
_CLI_NAMES = frozenset("nomos compliahead cli_main cli_main.py bootstrap.cli_main authority_signer authority_signer.py bootstrap.authority_signer".split())
_CLI_MUTATORS = frozenset("init approve reject enroll-authority bootstrap".split())
_KEYWORDS = frozenset("if then else elif do while until ! time coproc exec command builtin noglob nocorrect".split())
_WRAPPERS = frozenset("env sudo doas nohup nice ionice timeout gtimeout xargs parallel stdbuf caffeinate arch script unbuffer watch flock setsid taskpolicy sandbox-exec chronic".split())
_SHELLS, _DECODERS, _DEC_FLAGS = frozenset("sh bash zsh dash ksh mksh fish csh tcsh eval".split()), frozenset("base64 gbase64 base32 xxd openssl".split()), frozenset("-d -D --decode -r -rp -pr -revert --revert -di -Di".split())
_ALL_ARG_WRITERS = frozenset("tee rm rmdir unlink touch truncate chmod chown chgrp chflags xattr shred mkdir mv ln setfacl".split())
_DEST_WRITERS, _INPLACE_WRITERS = frozenset("cp install rsync ditto scp".split()), frozenset("sed gsed perl".split())
_TREE_WRITERS = frozenset("tar bsdtar gtar unzip patch gpatch git awk gawk".split())
_GIT_TREE_VERBS = frozenset("checkout restore reset apply am stash clean merge pull rebase switch cherry-pick revert mv rm read-tree checkout-index worktree submodule".split())
_WRITERS = _ALL_ARG_WRITERS | _DEST_WRITERS | _INPLACE_WRITERS | _TREE_WRITERS | {"dd", "sqlite3", "find"}
_ASSIGN, _PY_RE, _PY_ANY = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?="), re.compile(r"python[0-9.]*"), re.compile(r"(?<![\w.-])python[0-9.]*(?![\w.-])", re.IGNORECASE)
_PY_MUTATOR_API = re.compile(r"create_checkpoint|(?:approve|reject)_stepup_ticket|close_pending_stepup_ticket|(?:set|clear)_scoped_write_lease|enroll_authority|_write_signed_anchor|shred_subject_dek|transition_profile|apply_protected_wiring|authority_signer|cli_main")
_PY_CLI_FORMS, _OPS, _PUNCT = re.compile(r"-m\s*bootstrap\.cli_main\b|\S*cli_main\.py\b"), re.compile(r"&>>?|>\||>>?&?|<>|<<<|<<-?|<&?|[;|&()`]"), frozenset(";&|()<>`")
_PATCH_HDR_RE = re.compile(r"^(?:\*\*\* (?:Update|Add|Delete) File:\s*|\+\+\+ b/)(\S.*?)\s*$", re.MULTILINE)

@dataclasses.dataclass(frozen=True)
class _ShellScan:
    cli_mutates: bool
    protected_hits: tuple[str, ...]

def _tokens(text: str) -> list[tuple[str, bool]]:
    out, word, has_word, quote, i = [], [], False, "", 0
    while i < len(text):
        ch = text[i]
        if quote and (ch != "\\" or quote == "'"):
            quote = "" if ch == quote else quote
            word.extend("" if not quote else ch)
        elif ch == "\\":
            nt_sep = os.name == "nt" and i + 1 < len(text) and (text[i + 1].isalnum() or text[i + 1] in "._/\\:-")
            word.append("\\" if nt_sep else text[i + 1 : i + 2]); has_word, i = True, i + (0 if nt_sep else 1)
        elif ch in "'\"":
            if ch == "'" and word and word[-1] == "$" and text[i - 1] == "$" and (i - 1 - len(text[: i - 1].rstrip("\\"))) % 2 == 0: word.pop()
            quote, has_word = ch, True
        elif ch.isspace() or ch in _PUNCT:
            out.extend([("".join(word), False)] if has_word else [])
            word, has_word = [], False
            if ch in _PUNCT:
                j = next((k for k in range(i, len(text)) if text[k] not in _PUNCT), len(text))
                out.append((text[i:j], True))
                i = j - 1
            elif ch == "\n":
                out.append((";", True))
        else:
            word, has_word = [*word, ch], True
        i += 1
    if quote: raise ValueError("unbalanced quote")
    return [*out, ("".join(word), False)] if has_word else out
def _commands(toks: list[tuple[str, bool]]) -> list[tuple[list[str], list[str]]]:
    cmds, words, targets, pending = [], [], [], ""
    for tok, is_op in toks:
        if not is_op and pending:
            targets.extend([tok] if not (pending.startswith("<") or (pending.endswith("&") and (tok.isdigit() or tok == "-"))) else [])
            pending = ""
        elif not is_op and tok not in ("{", "}"):
            words.append(tok)
        else:
            for op in (_OPS.findall(tok) if is_op else [";"]):
                if op[0] in "<>" or op.startswith("&>"):
                    pending = op
                else:
                    cmds.append((words, targets))
                    words, targets, pending = [], [], ""
    return [c for c in [*cmds, (words, targets)] if c[0] or c[1]]
def _norm(word: str) -> str:
    base = (re.sub(r"\.(?:exe|cmd|bat)$", "", b) if os.name == "nt" else b) if (b := re.split(r"[/\\]", word)[-1].casefold()) else ""
    return m.group(1) if (m := re.fullmatch(r"-[a-z]*m(\S+)", base)) else base
def _program(words: list[str]) -> tuple[int, bool]:
    names = [_norm(w) for w in words]
    i = next((k for k in range(len(words)) if not (_ASSIGN.match(words[k]) or names[k] in _KEYWORDS)), len(words))
    hit = next((k for k in range(i + 1, len(words)) if names[k] in _CLI_NAMES or names[k] in _WRITERS), -1) if i < len(words) and (names[i] in _WRAPPERS or names[i] in _SHELLS or _PY_RE.fullmatch(names[i])) else -1
    return (hit, "xargs" in names[i:hit]) if hit >= 0 else (i, False)

def _cli_mutates(rest: list[str]) -> bool:
    low = [t.casefold() for t in rest]
    pos = [t for t in low if not t.startswith("-")]
    if not pos:
        return not any(t in ("-h", "--help") for t in low)
    if pos[0] in _CLI_MUTATORS or (pos[0] == "status" and any(len(o := t.split("=", 1)[0]) >= 3 and "--seal".startswith(o) for t in low)):
        return True
    return (pos[1:2] != ["show"]) if pos[0] == "lease" else (pos[0] == "profile" and len(pos) >= 2)
def _write_targets(name: str, args: list[str], root_str: str) -> list[str]:
    plain, opts, done = [], [], False
    for a in args:
        if a == "--" and not done:
            done = True
        else:
            (plain if done or not a.startswith("-") or a == "-" else opts).append(a)
    if name in ("dd", "sqlite3", "find"):
        return [a[3:] for a in args if a.startswith("of=")] if name == "dd" else (plain[:1] if name == "sqlite3" or any(a in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fls") for a in args) else [])
    if name in _TREE_WRITERS:
        val = lambda *fl: [args[k + 1] for k, a in enumerate(args[:-1]) if a in fl] + [a.split("=", 1)[1] for a in args if "=" in a and a.split("=", 1)[0] in fl] + [a[len(f) :] for f in fl if len(f) == 2 for a in args if a.startswith(f) and len(a) > 2 and a[2] != "="]  # noqa: E731
        dirs, words = val("-C", "-d", "--directory", "--work-tree"), [a for a in plain if a not in val("-C", "-c", "-d", "-i", "-f", "--directory", "--file")]
        if name in ("awk", "gawk"):
            return (words if "-f" in args else words[1:]) if "inplace" in val("-i", "--include") or "-iinplace" in args else []
        if name == "git" and any(v.casefold().split("=", 1)[0].strip() == "core.hookspath" for v in val("-c", "--config-env")): return [".git/hooks/"]
        if name == "git" and words[:1] == ["config"]:
            ro = any(o in ("--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l") for o in opts)
            if not ro and any(w.casefold() == "core.hookspath" or w.casefold().startswith("core.hookspath=") for w in words[1:]): return [".git/hooks/"]
            return [] if (ro or any(o in ("--global", "--system") for o in opts)) else [os.path.join(d, ".git/config") for d in (dirs or ["."])]
        if name in ("git", "patch", "gpatch"):
            return (dirs or [root_str]) if (name != "git" or (words[:1] and words[0] in _GIT_TREE_VERBS)) else []
        if name == "unzip": return [] if any(o in ("-l", "-t", "-v", "-Z", "-p") for o in opts) else dirs or ["."]
        if any(o in ("--extract", "--get") or (not o.startswith("--") and "x" in o) for o in opts) or re.fullmatch(r"[a-zA-Z]*x[a-zA-Z]*", (args or [""])[0]):
            return dirs or ["."]
        return val("--file") + [args[k + 1] for k, a in enumerate(args[:-1]) if re.fullmatch(r"-[a-zA-Z]*f[a-zA-Z]*", a) or (k == 0 and re.fullmatch(r"[a-zA-Z]*f[a-zA-Z]*", a))]
    if name in _DEST_WRITERS:
        return ([args[k + 1] for k, a in enumerate(args[:-1]) if a == "-t"] + [a[2:] for a in args if a.startswith("-t") and len(a) > 2 and a[2] != "="] + [a.split("=", 1)[1] for a in args if a.startswith("--target-directory=")]) or plain[-1:]
    return plain if name in _ALL_ARG_WRITERS or (name in _INPLACE_WRITERS and any(o.startswith("--in-place") or (not o.startswith("--") and "i" in o) for o in opts)) else []
def _protected_target(target: str, cwds: set[str], root_str: str) -> bool:
    t, prefixes = os.path.expandvars(os.path.expanduser(target)), IMMUTABLE_PROTECTED_PREFIXES + DATA_PROTECTED_PREFIXES
    if not t or "$" in t or "`" in t or ("{" in t and "}" in t) or (not os.path.isabs(t) and "" in cwds) or (len(t) >= 2 and t[1] == ":" and not os.path.isabs(t)):
        return bool(t)
    for base in [""] if os.path.isabs(t) else sorted(cwds):
        joined = os.path.join(base, t)
        for cand in (itertools.chain(itertools.islice(glob.iglob(joined), 200), [joined]) if any(c in t for c in "*?[") else [joined]):
            full, r_pfx = os.path.realpath(cand), root_str.rstrip(os.sep).casefold()
            if full.casefold() == root_str.casefold() or (full.casefold().startswith(r_pfx + os.sep) and (is_immutable_protected_path(rel := full[len(r_pfx) + 1 :].replace("\\", "/"), prefixes) or any(p.casefold().startswith(rel.casefold().rstrip("/") + "/") for p in prefixes))):
                return True
    return False
def analyze_shell_command(text: str, cwds: set[str], depth: int = 0, workspace_root: Path | None = None) -> tuple[bool, list[str]]:
    if depth > 6: return True, ["<nesting-too-deep>"]
    root_str = os.path.realpath(workspace_root or WORKSPACE_ROOT)
    try:
        toks = _tokens(text)
    except ValueError:
        toks = [(w, w[0] in _PUNCT) for w in re.findall(r"[;&|()<>`]+|[^\s;&|()<>`]+", text.replace("'", "").replace('"', ""))]
    cli, hits, seen_dec = False, [], False
    for words, targets in _commands(toks):
        k, via_xargs = _program(words) if words else (0, False)
        names = [_norm(w) for w in words]
        nested = [w.replace("$(", " ; ").replace("<(", " ; ").replace(">(", " ; ").replace("`", " ; ") for w in words if any(s in w for s in ("$(", "<(", ">(", "`"))]
        sh = next((j for j in range(k, len(words)) if names[j] in _SHELLS), -1) if k < len(words) and (names[k] in _SHELLS or names[k] in _WRAPPERS) else -1
        nested += ([" ".join(words[sh + 1 :])] if names[sh] == "eval" else [w for w in words[sh + 1 :] if not w.startswith("-")]) if sh >= 0 else []
        for script in nested:
            c, h = analyze_shell_command(script, cwds, depth + 1, workspace_root)
            cli, hits = cli or c, hits + h
        cli = cli or (k < len(words) and names[k] in _CLI_NAMES and _cli_mutates([] if via_xargs else words[k + 1 :]))
        inl = k < len(words) and (names[k] in ("node", "ruby", "php", "perl", "awk", "deno", "bun", "pypy3") or bool(_PY_RE.fullmatch(names[k]))) and (names[k] == "awk" or any(w in ("-e", "-c", "-r", "eval") or w.startswith(("-e", "-c", "-r", "-E", "<<")) for w in words[k + 1 :])) and bool(re.search(r"writeFileSync|appendFileSync|\bopen\s*\(|write_(?:text|bytes)|unlink|rmtree|sqlite3\.connect|os\.replace|os\.symlink|os\.link|os\.rename|os\.chmod|os\.makedirs|shutil\.\w+|symlink_to|hardlink_to|urllib\.request|subprocess\.\w+|getattr\s*\(|__import__\s*\(|importlib|fetch\(|fs\.(?:write|symlink|rm|unlink|rename)|>\s*['\"]", text))
        found = targets + (_write_targets(names[k], words[k + 1 :], root_str) if k < len(words) and names[k] in _WRITERS else []) + (["$(xargs)"] if via_xargs and names[k] in _WRITERS else []) + (re.findall(r"[A-Za-z0-9_~.-]*(?:/[A-Za-z0-9_./~-]+)|nomos|\.mcp\.json|\b(?:engine|governance)\b", text) if inl else [])
        hits += [t for t in found if _protected_target(t, cwds, root_str)]
        if seen_dec and k < len(words) and (sh >= 0 or any((names[j] == "node" or bool(_PY_RE.fullmatch(names[j]))) and (not any(not w.startswith("-") for w in words[j + 1 :]) or "-" in words[j + 1 :] or bool(re.search(r"\bstdin\b|\binput\s*\(|readFileSync\s*\(\s*0\b", " ".join(words[j + 1 :])))) for j in range(k, len(words)) if j == k or names[k] in _WRAPPERS)): hits.append("<decoded-shell-pipe>")
        seen_dec = seen_dec or (k < len(words) and any(names[j] in _DECODERS and any(w in _DEC_FLAGS for w in words[j + 1 :]) for j in range(k, len(words)) if j == k or names[k] in _WRAPPERS))
        if k < len(words) and names[k] in ("cd", "pushd"):
            dest = os.path.expandvars(os.path.expanduser(next((w for w in words[k + 1 :] if not w.startswith("-")), "~")))
            cwds |= {""} if "$" in dest else {os.path.realpath(os.path.join(c, dest)) for c in cwds if c}
    scan = _ShellScan(cli, tuple(hits))
    return scan.cli_mutates, list(scan.protected_hits)

def is_python_mutator(cmd_text: str) -> bool:
    return bool(_PY_ANY.search(cmd_text) and _PY_MUTATOR_API.search(_PY_CLI_FORMS.sub(" ", cmd_text)))

def extract_all_target_paths(inp: dict[str, Any]) -> list[str]:
    direct = str(inp.get("file_path") or inp.get("notebook_path") or inp.get("path") or inp.get("Path") or inp.get("TargetFile") or "")
    return [direct] if direct else list(dict.fromkeys(m for m in _PATCH_HDR_RE.findall(str(inp.get("patch") or inp.get("diff") or inp.get("input") or "")) if m != "/dev/null"))

def _extract_target_path(inp: dict[str, Any]) -> str: return (extract_all_target_paths(inp) or [""])[0]

def _extract_write_content(inp: dict[str, Any]) -> str:
    keys = ("content", "Content", "CodeContent", "new_string", "Replacement", "ReplacementContent", "patch", "diff", "input", "command", "CommandLine")
    parts = [str(inp.get(k, "")) for k in keys if inp.get(k)] + [str(c.get("ReplacementContent", "")) for c in (inp.get("ReplacementChunks") or []) if isinstance(c, dict) and c.get("ReplacementContent")]
    parts += [str(e.get("new_string") or e.get("Replacement") or e.get("ReplacementContent") or "") for e in (inp.get("edits") or []) if isinstance(e, dict)]
    return "\n".join(p for p in parts if p)

def resolve_workspace_write_target(raw_path: str, ws: Path) -> tuple[str, Path | None, str]:
    if not raw_path or not raw_path.strip():
        return "", None, "MISSING_WRITE_TARGET"
    ws_abs, ws_real, cleaned = Path(os.path.abspath(ws)), Path(os.path.realpath(ws)), raw_path.replace("\\", "/").strip()
    if not os.path.isabs(cleaned):
        tail_parts = [p for p in cleaned.split("/") if p and p != "."]
    else:
        cand, chain = Path(cleaned), [*reversed(Path(cleaned).parents), Path(cleaned)]
        if (idx := next((k for k, anc in enumerate(chain) if Path(os.path.realpath(anc)) == ws_real), -1)) < 0:
            real_c = Path(os.path.realpath(cand))
            return "", None, f"{'SYMLINK_WRITE_TARGET' if (real_c == ws_real or ws_real in real_c.parents) else 'OUT_OF_WORKSPACE_WRITE_BLOCKED'}:{raw_path}"
        if chain[idx] not in (ws_abs, ws_real) and chain[idx].is_symlink():
            return "", None, f"SYMLINK_WRITE_TARGET:{raw_path}"
        tail_parts = list(cand.parts[len(chain[idx].parts) :])
    cur = ws_real
    for part in tail_parts:
        cur = cur.parent if part == ".." else (cur if part in ("", ".") else cur / part)
        if cur != ws_real and ws_real not in cur.parents:
            return "", None, f"OUT_OF_WORKSPACE_WRITE_BLOCKED:{raw_path}"
        if part not in ("", ".", "..") and cur.is_symlink():
            return "", None, f"SYMLINK_WRITE_TARGET:{raw_path}"
    real_cur = Path(os.path.realpath(cur))
    return ("", None, f"OUT_OF_WORKSPACE_WRITE_BLOCKED:{raw_path}") if cur == ws_real or (real_cur != ws_real and ws_real not in real_cur.parents) else (cur.relative_to(ws_real).as_posix(), cur, "")

def _apply_patch_hunks(doc: str, patch_text: str, rel_path: str = "") -> tuple[str | None, bool]:
    hunks, cur_old, cur_new, active = [], None, [], not bool(_PATCH_HDR_RE.search(patch_text))
    for line in patch_text.splitlines():
        if m := _PATCH_HDR_RE.match(line):
            hunks.extend([(cur_old, cur_new)] if cur_old is not None and (cur_old or cur_new) else [])
            hdr = m.group(1).replace("\\", "/").lstrip("./")
            active = not rel_path or hdr == rel_path.lstrip("./") or hdr.endswith("/" + rel_path.lstrip("./"))
            cur_old, cur_new = ([], []) if (active and line.startswith("*** Add File:")) else (None, [])
        elif active and line.startswith("@@"):
            hunks.extend([(cur_old, cur_new)] if cur_old is not None and (cur_old or cur_new) else [])
            cur_old, cur_new = [], []
        elif active and cur_old is not None and not line.startswith(("*** ", "diff --git", "index ", "--- ", "+++ ", "\\")) and line.startswith((" ", "-", "+")):
            cur_old.extend([line[1:]] if line[0] in (" ", "-") else [])
            cur_new.extend([line[1:]] if line[0] in (" ", "+") else [])
    hunks.extend([(cur_old, cur_new)] if cur_old is not None and (cur_old or cur_new) else [])
    for old_l, new_l in hunks:
        if old_l and (old_s := "\n".join(old_l)) not in doc:
            return None, False
        doc = doc.replace("\n".join(old_l), "\n".join(new_l), 1) if old_l else ((f"{doc}\n" if doc and not doc.endswith("\n") else doc) + "\n".join(new_l))
    return (doc, True) if hunks else (None, False)

def reconstruct_post_edit_content(tool_name: str, inp: dict[str, Any], existing_file: Path | None, rel_path: str = "") -> tuple[str | None, bool]:
    if (t_cf := tool_name.casefold()) not in EDIT_TOOLS:
        return None, True
    if existing_file is not None and os.path.lexists(existing_file) and (existing_file.is_symlink() or not existing_file.is_file()):
        return None, False
    exists = existing_file is not None and existing_file.is_file()
    doc = existing_file.read_text(encoding="utf-8", errors="replace") if exists and existing_file else ""
    if t_cf == "apply_patch":
        return _apply_patch_hunks(doc, str(inp.get("patch") or inp.get("diff") or inp.get("input") or inp.get("content") or ""), rel_path)
    if isinstance(eds := inp.get("edits"), list) and eds:
        ops = [(e.get("old_string", e.get("Target", e.get("TargetContent"))), e.get("new_string", e.get("Replacement", e.get("ReplacementContent", ""))), bool(e.get("replace_all") or e.get("AllowMultiple"))) for e in eds if isinstance(e, dict)]
        ops = ops if len(ops) == len(eds) else []
    elif isinstance(chs := inp.get("ReplacementChunks"), list) and chs:
        ops = [(c.get("TargetContent", c.get("old_string")), c.get("ReplacementContent", c.get("new_string", "")), bool(c.get("AllowMultiple"))) for c in chs if isinstance(c, dict)]
        ops = ops if len(ops) == len(chs) else []
    elif any(k in inp for k in ("old_string", "TargetContent", "Target")):
        ok, nk = ("old_string", "new_string") if "old_string" in inp else (("TargetContent", "ReplacementContent") if "TargetContent" in inp else ("Target", "Replacement"))
        ops = [(inp.get(ok), inp.get(nk, ""), bool(inp.get("replace_all") or inp.get("AllowMultiple") or ok == "Target"))]
    else:
        ops = []
    for old_s, new_s, mult in ops:
        if not isinstance(old_s, str) or not isinstance(new_s, str) or (old_s == "" and exists and doc != "") or (old_s != "" and (not exists or old_s not in doc)):
            return None, False
        doc, exists = (new_s, True) if old_s == "" else (doc.replace(old_s, new_s) if mult else doc.replace(old_s, new_s, 1), True)
    return (doc, True) if ops else (None, False)

def validate_config_or_edit_payload(tool_name: str, rel_path: str, raw_content: str, recon_text: str | None, recon_ok: bool) -> str:
    t_cf, is_cfg = tool_name.casefold(), is_agent_config_path(rel_path)
    if t_cf in EDIT_TOOLS and (is_cfg or is_agent_instruction_path(rel_path)) and not recon_ok:
        return f"CONFIG_OR_INSTRUCTION_EDIT_UNMATCHED:{rel_path}"
    if is_cfg and (cand := (recon_text if t_cf in EDIT_TOOLS else (raw_content if t_cf in FULL_WRITE_TOOLS else None))) and cand.strip():
        try:
            return "" if isinstance(json.loads(cand.lstrip("\ufeff")), dict) else f"UNPARSEABLE_AGENT_CONFIG_JSON:{rel_path}"
        except (ValueError, RecursionError):
            return f"UNPARSEABLE_AGENT_CONFIG_JSON:{rel_path}"
    return ""
