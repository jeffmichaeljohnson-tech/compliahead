#!/usr/bin/env python3
"""
CompliAhead Cross-Platform `compliahead://` Deep-Link Router & OS Manifest Generator (`apps/desktop_shell/deep_link_router.py`).

Validates `compliahead://` URIs across macOS (`CFBundleURLTypes`), Windows (`HKEY_CURRENT_USER\\Software\\Classes\\compliahead`),
and Linux (`x-scheme-handler/compliahead`), rejecting traversal, symlinks, Trojan-Source bidi, NULs, and shell metacharacters,
and mapping validated intents exclusively to direct `bootstrap.cli_main` argument vectors (`argv`).
"""

from __future__ import annotations

import html, json, os, re, stat, sys, unicodedata, urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

inferred_anger_or_yelling: bool = False

DEEP_LINK_SCHEME: str = "compliahead"
MAX_DEEP_LINK_LEN: int = 512
ALLOWED_DEEP_LINK_ACTIONS: frozenset[str] = frozenset({"bootstrap", "studio", "verify", "pair", "trademark"})
ALLOWED_PROFILES: frozenset[str] = frozenset({"shield", "builder", "enterprise", "emergency"})
ALLOWED_STUDIO_TABS: frozenset[str] = frozenset(
    {"questionnaire", "covenant", "readiness", "shield", "shields", "biometric", "quorum", "inchat"}
)

ALLOWED_STUDIO_VIEWS: frozenset[str] = frozenset({"organizer", "advanced", "onboarding", "os-layer", "os_layer"})

_SAFE_TOKEN_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-]{0,127}$")
_HEX64_RE: re.Pattern[str] = re.compile(r"^[0-9a-fA-F]{64}$")
_WIN_ABS_RE: re.Pattern[str] = re.compile(r"^[A-Za-z]:\\")
_SHELL_META_CHARS: frozenset[str] = frozenset(";|&$`><\n\r\t\x00'\"\\!*?[]{}()~")
_MANIFEST_FORBIDDEN_CHARS: frozenset[str] = frozenset(";|&$`><\n\r\t\x00'\"!*?[]{}()~%")
_BIDI_AND_INVISIBLE: frozenset[str] = frozenset(
    "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069\u200b\u200c\u200d\u200e\u200f\u061c\ufeff"
)
_ACTION_PARAM_ALLOWLIST: dict[str, frozenset[str]] = {
    "bootstrap": frozenset({"workspace", "profile"}),
    "studio": frozenset({"tab", "view", "port"}),
    "verify": frozenset({"ticket_id", "port"}),
    "pair": frozenset({"session_id", "pub_sha256"}),
    "trademark": frozenset({"candidate"}),
}


@dataclass(frozen=True)
class ParsedDeepLink:
    scheme: str
    action: str
    params: dict[str, str]
    argv: tuple[str, ...]
    raw_uri: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "action": self.action,
            "params": dict(self.params),
            "argv": list(self.argv),
            "raw_uri": self.raw_uri,
        }


def _reject_control_or_bidi(raw: str, label: str) -> None:
    if not isinstance(raw, str):
        raise ValueError(f"NON_STRING_VALUE:{label}")
    for ch in raw:
        code = ord(ch)
        if code < 32 or code == 127 or ch in _BIDI_AND_INVISIBLE or unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Zl", "Zp"}:
            raise ValueError(f"CONTROL_OR_BIDI_CHAR_REJECTED:{label}")


def _validate_port(raw_port: str, default_port: int) -> int:
    if not raw_port:
        return default_port
    if not raw_port.isdigit():
        raise ValueError(f"INVALID_LOOPBACK_PORT:{raw_port}")
    port_num = int(raw_port)
    if not (1024 <= port_num <= 65535):
        raise ValueError(f"PORT_OUT_OF_UNPRIVILEGED_RANGE:{port_num}")
    return port_num


def _validate_workspace_arg(raw_ws: str, allowed_parent: Path | None) -> str:
    if not raw_ws:
        raw_ws = "."
    _reject_control_or_bidi(raw_ws, "workspace")
    if len(raw_ws) > 240:
        raise ValueError("WORKSPACE_PATH_TOO_LONG")
    if raw_ws.startswith("-"):
        raise ValueError("FLAG_INJECTION_IN_WORKSPACE_REJECTED")
    if any(ch in _SHELL_META_CHARS for ch in raw_ws if ch != "\\"):
        raise ValueError("SHELL_METACHAR_IN_WORKSPACE_REJECTED")
    if "\\" in raw_ws:
        raise ValueError("BACKSLASH_IN_WORKSPACE_URI_REJECTED")
    parts = [seg for seg in raw_ws.split("/") if seg]
    if any(seg == ".." for seg in parts):
        raise ValueError("PATH_TRAVERSAL_IN_WORKSPACE_REJECTED")

    candidate = Path(raw_ws)
    check_path = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
    cur = check_path
    checked: list[Path] = []
    while True:
        checked.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent
    for node in checked:
        if node.exists() and stat.S_ISLNK(os.lstat(node).st_mode):
            raise ValueError(f"SYMLINK_WORKSPACE_REJECTED:{node}")

    resolved = check_path.resolve()
    if allowed_parent is not None:
        parent_resolved = Path(allowed_parent).resolve()
        if not resolved.is_relative_to(parent_resolved):
            raise ValueError(f"WORKSPACE_OUTSIDE_ALLOWED_PARENT:{resolved}")
    return str(resolved) if candidate.is_absolute() or allowed_parent is not None else raw_ws


def _extract_single_query_map(query: str, action: str) -> dict[str, str]:
    if not query:
        return {}
    pairs = urllib.parse.parse_qsl(query, keep_blank_values=True, strict_parsing=False)
    allowed_keys = _ACTION_PARAM_ALLOWLIST[action]
    out: dict[str, str] = {}
    for key, val in pairs:
        _reject_control_or_bidi(key, "query_key")
        _reject_control_or_bidi(val, f"query_param:{key}")
        if key not in allowed_keys:
            raise ValueError(f"DISALLOWED_QUERY_PARAM:{action}:{key}")
        if key in out:
            raise ValueError(f"DUPLICATE_QUERY_PARAM_REJECTED:{key}")
        out[key] = val
    return out


def parse_and_validate_deep_link(
    uri: str,
    *,
    allowed_workspace_parent: Path | None = None,
) -> ParsedDeepLink:
    """Parse and strictly validate a `compliahead://` deep-link URI into a safe CLI `argv`."""
    if not isinstance(uri, str) or not uri:
        raise ValueError("EMPTY_DEEP_LINK_URI")
    if len(uri) > MAX_DEEP_LINK_LEN:
        raise ValueError(f"DEEP_LINK_URI_TOO_LONG:{len(uri)}>{MAX_DEEP_LINK_LEN}")
    _reject_control_or_bidi(uri, "uri")

    split = urllib.parse.urlsplit(uri)
    if split.scheme != DEEP_LINK_SCHEME:
        raise ValueError(f"UNSUPPORTED_DEEP_LINK_SCHEME:{split.scheme}")
    if split.username or split.password or split.port is not None:
        raise ValueError("USERINFO_OR_PORT_FORBIDDEN_IN_DEEP_LINK")
    if split.fragment:
        raise ValueError("FRAGMENT_FORBIDDEN_IN_DEEP_LINK")
    if split.path not in ("", "/"):
        raise ValueError(f"EXTRA_PATH_SEGMENTS_FORBIDDEN:{split.path}")

    action = (split.hostname or "").strip()
    if split.netloc != action or action not in ALLOWED_DEEP_LINK_ACTIONS:
        raise ValueError(f"UNKNOWN_DEEP_LINK_ACTION:{split.netloc}")

    qmap = _extract_single_query_map(split.query, action)
    norm_params: dict[str, str] = {}

    if action == "bootstrap":
        ws_val = _validate_workspace_arg(qmap.get("workspace", "."), allowed_workspace_parent)
        prof = qmap.get("profile", "shield").strip().lower() or "shield"
        if prof not in ALLOWED_PROFILES:
            raise ValueError(f"INVALID_GOVERNANCE_PROFILE:{prof}")
        norm_params = {"workspace": ws_val, "profile": prof}
        argv: tuple[str, ...] = ("bootstrap", ws_val, "--profile", prof)
    elif action == "studio":
        tab = qmap.get("tab", "readiness").strip().lower() or "readiness"
        if tab not in ALLOWED_STUDIO_TABS:
            raise ValueError(f"INVALID_STUDIO_TAB:{tab}")
        port_num = _validate_port(qmap.get("port", ""), 8430)
        view = qmap.get("view", "").strip().lower()
        if view and view not in ALLOWED_STUDIO_VIEWS:
            raise ValueError(f"INVALID_STUDIO_VIEW:{view}")
        norm_params = {"tab": tab, "port": str(port_num), **({"view": view} if view else {})}
        argv = ("studio", "--host", "127.0.0.1", "--port", str(port_num))
    elif action == "verify":
        ticket = qmap.get("ticket_id", "").strip()
        if ticket and not _SAFE_TOKEN_RE.fullmatch(ticket):
            raise ValueError("INVALID_STEPUP_TICKET_ID")
        port_num = _validate_port(qmap.get("port", ""), 8421)
        norm_params = {"port": str(port_num), **({"ticket_id": ticket} if ticket else {})}
        argv = ("verify-human", "--port", str(port_num), *(("--ticket-id", ticket) if ticket else ()))
    elif action == "pair":
        sid = qmap.get("session_id", "").strip()
        if not sid or not _SAFE_TOKEN_RE.fullmatch(sid):
            raise ValueError("MISSING_OR_INVALID_PAIR_SESSION_ID")
        pub_hash = qmap.get("pub_sha256", "").strip().lower()
        if pub_hash and not _HEX64_RE.fullmatch(pub_hash):
            raise ValueError("INVALID_PAIR_PUB_SHA256")
        norm_params = {"session_id": sid, **({"pub_sha256": pub_hash} if pub_hash else {})}
        argv = ("zk-bridge", "pair", "--session-id", sid, *(( "--pub-sha256", pub_hash) if pub_hash else ()))
    else:
        cand_raw = unicodedata.normalize("NFKC", qmap.get("candidate", "")).strip()
        _reject_control_or_bidi(cand_raw, "candidate")
        if not cand_raw or len(cand_raw) > 80 or cand_raw.startswith("-"):
            raise ValueError("MISSING_OR_INVALID_TRADEMARK_CANDIDATE")
        if any(ch in _SHELL_META_CHARS for ch in cand_raw):
            raise ValueError("SHELL_METACHAR_IN_CANDIDATE_REJECTED")
        norm_params = {"candidate": cand_raw}
        argv = ("trademark", cand_raw)

    return ParsedDeepLink(scheme=DEEP_LINK_SCHEME, action=action, params=norm_params, argv=argv, raw_uri=uri)


def studio_navigation_path(parsed: ParsedDeepLink) -> str:
    """Return the Studio webview path for a validated `studio`, `verify`, or `pair` deep link, else an empty string."""
    if parsed.action == "studio":
        view = parsed.params.get("view", "")
        if view in ("os-layer", "os_layer"):
            return "/os-layer?host=tauri"
        if view:
            return "/?" + urllib.parse.urlencode({"view": view})
        return "/?" + urllib.parse.urlencode({"tab": parsed.params["tab"]})
    if parsed.action == "verify":
        ticket = parsed.params.get("ticket_id", "")
        return "/?" + urllib.parse.urlencode({"tab": "tab-verify", **({"ticket_id": ticket} if ticket else {})})
    if parsed.action == "pair":
        return "/?" + urllib.parse.urlencode({"tab": "quorum", "pair_session_id": parsed.params["session_id"]})
    return ""


def generate_os_protocol_manifests(
    executable_path: str = "/usr/local/bin/compliahead-desktop",
) -> dict[str, str]:
    """Generate macOS `Info.plist`, Linux `.desktop`, and Windows `.reg` protocol handler manifests."""
    _reject_control_or_bidi(executable_path, "executable_path")
    is_abs = executable_path.startswith("/") or bool(_WIN_ABS_RE.match(executable_path))
    if not executable_path or not is_abs or len(executable_path) > 240 or any(ch in _MANIFEST_FORBIDDEN_CHARS for ch in executable_path):
        raise ValueError("UNSAFE_EXECUTABLE_PATH_FOR_MANIFEST")

    exec_basename = Path(executable_path.replace("\\", "/")).name
    xml_exec = html.escape(exec_basename, quote=True)
    macos_plist = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"https://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n'
        "<dict>\n"
        "  <key>CFBundleIdentifier</key>\n"
        "  <string>org.compliahead.studio</string>\n"
        "  <key>CFBundleName</key>\n"
        "  <string>CompliAhead Studio</string>\n"
        "  <key>CFBundleExecutable</key>\n"
        f"  <string>{xml_exec}</string>\n"
        "  <key>CFBundleURLTypes</key>\n"
        "  <array>\n"
        "    <dict>\n"
        "      <key>CFBundleURLName</key>\n"
        "      <string>io.compliahead.protocol</string>\n"
        "      <key>CFBundleURLSchemes</key>\n"
        "      <array>\n"
        "        <string>compliahead</string>\n"
        "      </array>\n"
        "    </dict>\n"
        "  </array>\n"
        "</dict>\n"
        "</plist>\n"
    )
    linux_desktop = (
        "[Desktop Entry]\n"
        "Version=1.0\n"
        "Type=Application\n"
        "Name=CompliAhead Studio\n"
        "Comment=Sovereign AI Compliance & WORM Verification Desktop Shell\n"
        f'Exec="{executable_path}" %u\n'
        "Terminal=false\n"
        "Categories=Development;Security;\n"
        "MimeType=x-scheme-handler/compliahead;\n"
        "NoDisplay=true\n"
    )
    win_escaped = executable_path.replace("\\", "\\\\")
    windows_reg = (
        "Windows Registry Editor Version 5.00\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\Classes\\compliahead]\r\n"
        '@="URL:CompliAhead Protocol"\r\n'
        '"URL Protocol"=""\r\n\r\n'
        "[HKEY_CURRENT_USER\\Software\\Classes\\compliahead\\shell\\open\\command]\r\n"
        f'@="\\"{win_escaped}\\" \\"%1\\""\r\n'
    )
    return {
        "macos_info_plist": macos_plist,
        "linux_desktop_entry": linux_desktop,
        "windows_registry_reg": windows_reg,
    }


def cli_route_deep_link(argv: list[str] | None = None) -> int:
    """CLI entrypoint validating a `compliahead://` URI and optionally emitting OS handler manifests."""
    os.umask(0o077)
    args = list(sys.argv[1:] if argv is None else argv)
    emit_manifests = "--emit-manifests" in args
    execute_cmd = "--execute" in args
    confirm_bootstrap = "--confirm-bootstrap" in args
    allowed_parent: Path | None = None
    positional: list[str] = []
    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok in ("--emit-manifests", "--execute", "--confirm-bootstrap"):
            idx += 1
        elif tok == "--allowed-workspace-parent" and idx + 1 < len(args):
            allowed_parent = Path(args[idx + 1]).resolve()
            idx += 2
        else:
            positional.append(tok)
            idx += 1

    if len(positional) != 1:
        sys.stdout.write(json.dumps({"error": "SINGLE_DEEP_LINK_URI_REQUIRED"}, sort_keys=True) + "\n")
        return 2
    try:
        parsed = parse_and_validate_deep_link(positional[0], allowed_workspace_parent=allowed_parent)
    except ValueError as exc:
        sys.stdout.write(json.dumps({"valid": False, "error": str(exc)}, sort_keys=True) + "\n")
        return 2

    if execute_cmd and parsed.action == "bootstrap" and allowed_parent is None and not confirm_bootstrap:
        sys.stdout.write(json.dumps({"valid": False, "error": "BOOTSTRAP_EXECUTION_REQUIRES_CONFIRM_OR_ALLOWED_PARENT"}, sort_keys=True) + "\n")
        return 2

    out: dict[str, Any] = {"valid": True, "parsed": parsed.to_dict(), "navigation_path": studio_navigation_path(parsed)}
    if emit_manifests:
        out["os_manifests"] = generate_os_protocol_manifests()
    if execute_cmd:
        from bootstrap.cli_main import main as cli_main

        return int(cli_main(list(parsed.argv)))
    sys.stdout.write(json.dumps(out, indent=2, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_route_deep_link())
