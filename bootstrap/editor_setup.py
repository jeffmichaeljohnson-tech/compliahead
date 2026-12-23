"""Explicit, local user-level MCP setup. Discovery inspects metadata only."""
from __future__ import annotations

from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
import stat
import threading
import tomllib

from bootstrap import runtime_setup
from bootstrap.editor_status import HOSTS

_FILES = {"codex": (".codex", "config.toml"), "cursor": (".cursor", "mcp.json")}
_HINTS = {"grok": ".grok", "windsurf": ".windsurf"}
_LIMIT = 1024 * 1024
_ERROR = "Refresh editor setup or use manual settings"
_LOCK = threading.Lock()
# Session-only undo records contain positions and checksums, never configuration text.
_UNDO = {}


def _require(ok):
    if not ok:
        raise ValueError(_ERROR)


def _stamp(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _info(folder, name):
    try:
        info = os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return None
    _require(stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
             and info.st_size <= _LIMIT and not info.st_mode & 0o7133 and info.st_mode & 0o600 == 0o600)
    return _stamp(info)


@contextmanager
def _target(project, editor):
    home = Path.home()
    directory, name = _FILES[editor]
    _require(os.name == "posix" and home.is_absolute() and home.resolve(strict=True) == home
             and project.resolve(strict=True) == project and project.is_dir() and project != home
             and project not in (home / directory).parents and home / directory not in (project, *project.parents))
    if editor == "codex":
        _require(os.environ.get("CODEX_HOME", str(home / directory)) == str(home / directory))
    flags = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY
    home_fd = os.open(home, flags)
    try:
        folder = os.open(directory, flags, dir_fd=home_fd)
        try:
            for fd in (home_fd, folder):
                info = os.fstat(fd)
                _require(info.st_uid == os.getuid() and not info.st_mode & 0o022)
            yield folder, name
        finally:
            os.close(folder)
    finally:
        os.close(home_fd)


def _snapshot(project, editor, folder, name):
    info = os.fstat(folder)
    identity = (info.st_dev, info.st_ino)
    _require(os.path.samestat(info, (Path.home() / _FILES[editor][0]).lstat()))
    stamp = _info(folder, name)
    revision = sha256(repr((project, _stamp(project.stat())[:2], editor, identity, stamp)).encode()).hexdigest()
    return revision, stamp


def _entry(project, editor):
    entry = runtime_setup.connection_settings(project, editor)
    if "-m" in entry["args"]:
        runtime = runtime_setup.ROOT.resolve(strict=True)
        _require(project != runtime and project not in runtime.parents)
    for item in (entry["command"], *entry["args"]):
        path = Path(item)
        if path.is_absolute():
            _require(project not in path.parents and project not in path.resolve(strict=True).parents)
    return entry


def _action(project, editor, revision):
    record = _UNDO.get((project, editor))
    return "disconnect" if record and record[0] == revision else "connect"


def suggestions(project):
    """Directory presence is a hint only. Never open a settings file for discovery."""
    project = Path(project)
    result = []
    with _LOCK:
        for editor in HOSTS:
            row = dict(editor=editor, detected=False, action="manual", revision="")
            result.append(row)
            try:
                hint = _FILES[editor][0] if editor in _FILES else _HINTS[editor]
                row["detected"] = stat.S_ISDIR((Path.home() / hint).lstat().st_mode)
                if not row["detected"] or editor not in _FILES:
                    continue
                with _target(project, editor) as (folder, name):
                    revision, _ = _snapshot(project, editor, folder, name)
                    action = _action(project, editor, revision)
                    if action == "connect":
                        _entry(project, editor)
                    row.update(action=action, revision=revision)
            except (ValueError, RuntimeError, OSError, AttributeError, KeyError):
                continue
    return result


def _unique(pairs):
    _require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def _invalid(_):
    raise ValueError(_ERROR)


def _insert(text, editor, entry):
    codex = editor == "codex"
    parse = tomllib.loads if codex else json.JSONDecoder(object_pairs_hook=_unique, parse_constant=_invalid).decode
    data = parse(text)
    key = "mcp_servers" if codex else "mcpServers"
    _require(type(data) is dict and not any(k.casefold().replace("_", "") == "mcpservers" and k != key
                                            for k in data))
    servers = data.get(key, {})
    _require(type(servers) is dict and all(type(v) is dict for v in servers.values())
             and len({k.casefold() for k in servers}) == len(servers))
    if "compliahead" in servers and servers["compliahead"] == entry:
        return None
    _require(not any(k.casefold() == "compliahead" for k in servers))
    if codex:
        # Keep comments, formatting and other sections byte-for-byte.
        def encode(v):
            return json.dumps(v, ensure_ascii=False)

        block = ('\n[mcp_servers.compliahead]\ncommand = ' + encode(entry["command"])
                 + '\nargs = ' + encode(entry["args"]) + '\n[mcp_servers.compliahead.env]\n'
                 + "".join(f"{k} = {encode(v)}\n" for k, v in entry["env"].items()))
        pos = len(text)
    else:
        # Insert at the start of the target object without rewriting unrelated settings.
        pos = text.index("{") + 1
        block = '"compliahead": ' + json.dumps(entry)
        if key in data:
            decoder = json.JSONDecoder()
            for _ in data:
                while text[pos].isspace():
                    pos += 1
                field, pos = decoder.raw_decode(text, pos)
                pos = text.index(":", pos) + 1
                while text[pos].isspace():
                    pos += 1
                if field == key:
                    _require(text[pos] == "{")
                    pos += 1
                    break
                _, pos = decoder.raw_decode(text, pos)
                pos = text.index(",", pos) + 1
            if servers:
                block += ", "
        else:
            block = '"mcpServers": {' + block + '}' + (", " if data else "")
    data[key] = {**servers, "compliahead": entry}
    updated = text[:pos] + block + text[pos:]
    _require(parse(updated) == data)
    return updated, pos, len(block)


def _read(folder, name, stamp):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=folder)
    with os.fdopen(fd, "rb") as stream:
        _require(_stamp(os.fstat(fd)) == stamp)
        data = stream.read(_LIMIT + 1)
        _require(len(data) == stamp[3] and _stamp(os.fstat(fd)) == stamp)
        return data.decode("utf-8")


def _save(folder, name, stamp, text, check):
    if text is None:
        check()
        os.unlink(name, dir_fd=folder)
        return
    data = text.encode("utf-8")
    _require(len(data) <= _LIMIT)
    # An absent target is created exclusively. Existing files use an adjacent
    # private staging file and a fresh identity check before replacement.
    target = name if stamp is None else ".compliahead-" + secrets.token_hex(16)
    check()
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=folder)
    created = os.fstat(fd)
    try:
        with os.fdopen(fd, "wb") as stream:
            _require(stream.write(data) == len(data))
            stream.flush()
            if stamp is not None:
                os.fchmod(fd, stat.S_IMODE(stamp[2]))
            os.fsync(fd)
            _require(os.path.samestat(created, os.stat(target, dir_fd=folder, follow_symlinks=False)))
            if stamp is not None:
                check()
                os.replace(target, name, src_dir_fd=folder, dst_dir_fd=folder)
    except BaseException:
        if os.path.samestat(created, os.stat(target, dir_fd=folder, follow_symlinks=False)):
            os.unlink(target, dir_fd=folder)
        raise


def apply_setup(project, editor, action, revision):
    """Handle one explicit choice. No client path, command, credentials or settings text."""
    try:
        project = Path(project)
        _require(type(editor) is str and editor in _FILES and type(revision) is str and type(action) is str)
        with _LOCK, _target(project, editor) as (folder, name):
            current, stamp = _snapshot(project, editor, folder, name)
            _require(current == revision and action == _action(project, editor, revision))

            def check():
                _require(_snapshot(project, editor, folder, name) == (revision, stamp))

            text = _read(folder, name, stamp) if stamp else ("{}" if editor == "cursor" else "")
            check()
            key = (project, editor)
            if action == "disconnect":
                _, pos, length, created, digest = _UNDO[key]
                _require(sha256(text.encode()).digest() == digest)
                _save(folder, name, stamp, None if created else text[:pos] + text[pos + length:], check)
                del _UNDO[key]
                return dict(editor=editor, status="removed")
            change = _insert(text, editor, _entry(project, editor))
            if change is None:
                return dict(editor=editor, status="already_configured")
            updated, pos, length = change
            _save(folder, name, stamp, updated, check)
            fresh, info = _snapshot(project, editor, folder, name)
            _require(_read(folder, name, info) == updated)
            _UNDO[key] = (fresh, pos, length, stamp is None, sha256(updated.encode()).digest())
            return dict(editor=editor, status="configured")
    except (ValueError, OSError, TypeError, RuntimeError, KeyError, AttributeError, OverflowError):
        pass
    raise ValueError(_ERROR)
