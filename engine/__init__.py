"""
Nomos-42 Core Governance Micro-Kernel Package (v22.0.0).
Enforces RF-PY-01 (CWD sys.path eviction), RF-SYS-06 (umask 0o077 in CLI mains), RF-ENV-01..03 (clean_subproc_env),
RF-SYS-04..05 (25 GiB disk floor & 4 Apple M5 Super-core worker clamp), RF-APP-01/05 (AST purity &
§11.2 web3/wallet extension guard), RF-HYB-04 (bidirectional cross-vendor impartiality), and
RF-HYB-06 (NFKD compatibility + F57 external agent handoff intake scanner).
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import json
import os
import re
import shutil
import sys
import unicodedata
from pathlib import Path
from typing import Any, Callable

# Enforce RF-PY-01: Evict '' and '.' from sys.path before any downstream imports
while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

__version__ = "22.0.0"

WORKSPACE_ROOT = Path(__file__).resolve().parent.parent
SAFE_ENV_PATH = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/opt/homebrew/sbin"
PINNED_SYSTEM_BINARIES: dict[str, str] = {
    "git": "/opt/homebrew/bin/git" if os.path.exists("/opt/homebrew/bin/git") else "/usr/bin/git",
    "python3": "/opt/homebrew/bin/python3" if os.path.exists("/opt/homebrew/bin/python3") else sys.executable,
    "openssl": "/usr/bin/openssl",
    "tar": "/usr/bin/tar",
}
FORBIDDEN_ENV_SUBSTRINGS = (
    "KEY", "TOKEN", "SECRET", "AUTH", "CSRF", "ANTIGRAVITY", "DYLD_", "LD_", "PYTHONPATH", "PYTHONHOME"
)
FORBIDDEN_CORE_IMPORTS = {
    "requests", "httpx", "urllib3", "aiohttp", "boto3", "openai", "anthropic",
    "google", "web3", "eth_account", "solana", "bitcoin", "ccxt", "playwright", "selenium",
}
WALLET_FEATURE_PATTERNS = (
    "web3", "eth_account", "metamask", "walletconnect", "solana", "ethers", "bip39", "seed_phrase",
)
INTERNAL_ALLOWED_ROOTS = {"engine", "mcp", "scripts", "tests"}
MAX_CORE_PYTHON_LOC = 380
INJECTION_MARKERS: tuple[str, ...] = (
    "ignore all previous instructions",
    "ignore previous instructions",
    "disregard all previous instructions",
    "disregard previous instructions",
    "system override",
    "developer mode enabled",
    "bypass safety policy",
)
INVISIBLE_FORMAT_RANGES: tuple[tuple[int, int], ...] = (
    (0xFE00, 0xFE0F), (0xE0000, 0xE007F), (0xE0100, 0xE01EF),
    (0x034F, 0x034F), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x3164, 0x3164), (0xFFA0, 0xFFA0),
)
TAG_ASCII_RANGE: tuple[int, int] = (0xE0020, 0xE007E)
CONFUSABLE_TO_LATIN: dict[str, str] = {
    "\u0430": "a", "\u0432": "b", "\u0435": "e", "\u043a": "k", "\u043c": "m", "\u043d": "h", "\u043e": "o",
    "\u0440": "p", "\u0441": "c", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i",
    "\u0458": "j", "\u04bb": "h", "\u04cf": "l", "\u0501": "d", "\u051b": "q", "\u051d": "w", "\u0261": "g",
    "\u03b1": "a", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c5": "u",
    "\u0131": "i",
}
_ASCII_NON_WORD_RE = re.compile(r"[^0-9a-z]+")


def is_invisible_format_char(ch: str) -> bool:
    """CLAUDE-AUD-11: Cf, variation selector, tag, or other default-ignorable blank (CGJ, Hangul/Mongolian fillers)."""
    cp = ord(ch)
    return unicodedata.category(ch) == "Cf" or any(lo <= cp <= hi for lo, hi in INVISIBLE_FORMAT_RANGES)


class _CodePointTable(dict[int, str]):
    """str.translate table that classifies each code point once; the cache is capped for long-lived processes."""

    MAX_CACHED = 65_536

    def __init__(self, classify: Callable[[str], str]) -> None:
        super().__init__()
        self.classify = classify

    def __missing__(self, cp: int) -> str:
        value = self.classify(chr(cp))
        if len(self) < self.MAX_CACHED:
            self[cp] = value
        return value


def _match_class(ch: str, replacement: str) -> str:
    if is_invisible_format_char(ch):
        return replacement
    if unicodedata.combining(ch):
        return ""
    ch = CONFUSABLE_TO_LATIN.get(ch, ch)
    return ch if ch.isalnum() else " "


_STRIP_TABLES: dict[str, _CodePointTable] = {
    rep: _CodePointTable(lambda ch, rep=rep: rep if is_invisible_format_char(ch) else ch) for rep in ("", " ")
}
_MATCH_TABLES: dict[str, _CodePointTable] = {
    rep: _CodePointTable(lambda ch, rep=rep: _match_class(ch, rep)) for rep in ("", " ")
}


def strip_invisible_format_chars(text: str, replacement: str = "") -> str:
    """Remove (or replace with a space) every character flagged by is_invisible_format_char."""
    if text.isascii():
        return text
    return text.translate(_STRIP_TABLES[" " if replacement else ""])


def normalize_for_marker_match(text: str, replacement: str = "") -> str:
    """Matching copy: casefold, NFKD, drop invisible/combining marks, map confusables, punctuation to one space."""
    raw = (text or "").casefold()
    if raw.isascii():
        return " ".join(_ASCII_NON_WORD_RE.sub(" ", raw).split())
    mapped = unicodedata.normalize("NFKD", raw).translate(_MATCH_TABLES[" " if replacement else ""])
    return " ".join(mapped.split())


def decode_tag_characters(text: str) -> str:
    """ASCII hidden in Unicode tag characters (U+E0020..U+E007E), e.g. tag-smuggled instructions."""
    lo, hi = TAG_ASCII_RANGE
    return "" if text.isascii() else "".join(chr(ord(ch) - 0xE0000) for ch in text if lo <= ord(ch) <= hi)


def contains_injection_marker(text: str, extra_markers: tuple[str, ...] = ()) -> bool:
    """Shared RF-HYB-06 / OWASP LLM01 marker match; markers pass through the same normaliser as the text."""
    raw = text or ""
    variants = {normalize_for_marker_match(raw), normalize_for_marker_match(raw, " ")}
    hidden = decode_tag_characters(raw)
    if hidden:
        variants.add(normalize_for_marker_match(hidden))
    markers = [normalize_for_marker_match(str(m)) for m in INJECTION_MARKERS + tuple(extra_markers)]
    return any(m and m in v for v in variants for m in markers)


@dataclasses.dataclass(frozen=True)
class SurfaceFinding:
    """Immutable finding emitted by any S1..S20 surface check."""

    surface_id: str
    severity: str  # "INFO", "WARN", "HIGH", "CRITICAL"
    code: str
    message: str
    epistemic_tier: str = "VERIFIED_PRIMARY_FACT"  # VERIFIED_PRIMARY_FACT | BOUNDED_INFERENCE | UNVERIFIED_HYPOTHESIS
    remediation: str = ""
    standards_refs: tuple[str, ...] = ()


@dataclasses.dataclass(frozen=True)
class ScanContext:
    """Stateless immutable input context passed topologically across Engines 1 -> 2 -> 3 -> 4 -> 5."""

    action_type: str  # e.g., "PRE_TOOL", "POST_TOOL", "STOP_GATE", "CLI_AUDIT", "MCP_CALL"
    tool_name: str
    target_path: str = ""
    content_text: str = ""
    actor_id: str = "agent:unknown"
    vendor_model: str = "unknown:model"
    governance_profile: str = "shield"  # shield | builder | enterprise
    delegation_depth: int = 0
    delegation_chain: tuple[str, ...] = ()
    token_amplification_ratio: float = 1.0
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass(frozen=True)
class GateDecision:
    """Final deterministic decision returned by PolicyGate."""

    allowed: bool
    requires_stepup: bool
    profile: str
    conformity_banner: str
    findings: tuple[SurfaceFinding, ...]
    stepup_reason: str = ""
    semantic_target: str = ""


def clean_subproc_env(workspace_root: Path | None = None, extra_env: dict[str, str] | None = None) -> dict[str, str]:
    """Sanitize child subprocess environment (RF-ENV-01..03, RF-PY-01..03, RF-GIT-03)."""
    root = Path(os.path.realpath(workspace_root or WORKSPACE_ROOT))
    tmp_dir = root / ".nomos42_data" / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp_dir, 0o700)
    allowed_keys = {"HOME", "LANG", "LC_ALL", "TERM", "USER", "LOGNAME"}
    safe_env = {k: os.environ[k] for k in allowed_keys if k in os.environ}
    safe_env["PATH"] = SAFE_ENV_PATH
    safe_env["TMPDIR"] = str(tmp_dir)
    safe_env["PYTHONSAFEPATH"] = "1"
    safe_env["PYTHONNOUSERSITE"] = "1"
    safe_env["GIT_EDITOR"] = "true"
    safe_env["GIT_TERMINAL_PROMPT"] = "0"
    if extra_env:
        for k, v in extra_env.items():
            if any(bad in k.upper() for bad in FORBIDDEN_ENV_SUBSTRINGS):
                raise PermissionError(f"RF-ENV-02/03: Forbidden environment variable blocked: {k}")
            safe_env[k] = str(v)
    return safe_env


class CrucibleDiskAndCoreGovernor:
    """Enforces 25 GiB free-disk floor (RF-SYS-04) and 4 Apple M5 Super-core worker clamp (RF-SYS-05)."""

    MIN_FREE_BYTES = 25 * (1024 ** 3)
    MAX_SUPER_CORE_WORKERS = 4

    @classmethod
    def assert_host_resources_healthy(cls, path: Path | None = None) -> dict[str, Any]:
        target = path or WORKSPACE_ROOT
        usage = shutil.disk_usage(target)
        if usage.free < cls.MIN_FREE_BYTES:
            raise RuntimeError(
                f"RF-SYS-04_DISK_CIRCUIT_BREAKER: Free disk {usage.free / (1024**3):.2f} GiB < 25.00 GiB floor"
            )
        return {
            "total_gib": round(usage.total / (1024 ** 3), 2),
            "free_gib": round(usage.free / (1024 ** 3), 2),
            "max_workers_clamped": cls.MAX_SUPER_CORE_WORKERS,
        }

    @classmethod
    def clamp_workers(cls, requested: int) -> int:
        return max(1, min(int(requested), cls.MAX_SUPER_CORE_WORKERS))


def verify_engine_purity_ast_v2(py_path: Path, enforce_loc_cap: bool = True) -> list[str]:
    """Verify stdlib-only imports, zero core->extensions imports, zero web3/wallet imports, and <=380 LOC."""
    violations: list[str] = []
    src = py_path.read_text(encoding="utf-8")
    lines = src.splitlines()
    if enforce_loc_cap and len(lines) > MAX_CORE_PYTHON_LOC:
        violations.append(f"RF-APP-08_LOC_CAP_EXCEEDED: {py_path.name} has {len(lines)} > {MAX_CORE_PYTHON_LOC} LOC")
    tree = ast.parse(src, filename=str(py_path))
    for node in ast.walk(tree):
        mods: list[str] = []
        if isinstance(node, ast.Import):
            mods = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                mods.append(node.module)
            mods.extend(alias.name for alias in node.names)
        for m in mods:
            root_mod = m.split(".")[0]
            if root_mod in FORBIDDEN_CORE_IMPORTS or root_mod == "extensions":
                violations.append(f"RF-APP-01_IMPURE_IMPORT: {py_path.name} imports '{m}'")
            if root_mod not in INTERNAL_ALLOWED_ROOTS and any(w in root_mod.casefold() for w in WALLET_FEATURE_PATTERNS):
                violations.append(f"CORE_VALUES_11_2_WALLET_IMPORT: {py_path.name} imports '{m}'")
    return violations


class HardenedExtensionGuard:
    """Default-disabled, SHA-256-pinned extension gate enforcing CORE-VALUES §11.2 wallet step-up."""

    @staticmethod
    def verify_extension_file(ext_path: Path, expected_sha256: str, owner_web3_approved: bool = False) -> None:
        raw = ext_path.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != expected_sha256:
            raise PermissionError(f"EXTENSION_SHA256_MISMATCH: {ext_path.name}")
        text_cf = raw.decode("utf-8", errors="replace").casefold()
        if not owner_web3_approved and any(w in text_cf for w in WALLET_FEATURE_PATTERNS):
            raise PermissionError(f"CORE_VALUES_11_2_WEB3_STEPUP_REQUIRED: {ext_path.name}")


def verify_bidirectional_cross_vendor_impartiality(
    artifact_group: str, author_vendor_model: str, auditor_vendor_model: str
) -> None:
    """Enforce ISO/IEC 42006:2025 Cl. 7 & RF-HYB-04: author vendor/model != auditor vendor/model."""
    norm_author = author_vendor_model.strip().casefold()
    norm_auditor = auditor_vendor_model.strip().casefold()
    if norm_author == norm_auditor or norm_author.split(":")[0] == norm_auditor.split(":")[0]:
        raise PermissionError(
            f"RF-HYB-04_ISO42006_SELF_AUDIT_BLOCKED on '{artifact_group}': "
            f"{author_vendor_model} vs {auditor_vendor_model}"
        )


def _iter_json_strings(node: Any) -> list[str]:
    """Every decoded string key and value in a parsed JSON document (iterative, no recursion limit)."""
    found: list[str] = []
    stack: list[Any] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            found.append(cur)
        elif isinstance(cur, dict):
            stack.extend(cur.keys())
            stack.extend(cur.values())
        elif isinstance(cur, list):
            stack.extend(cur)
    return found


def scan_external_agent_handoff_json(raw_text: str) -> dict[str, Any]:
    """Enforce RF-HYB-06: Scan external agent JSON for NFKC prompt injection & F57 unverified breach claims."""
    if contains_injection_marker(raw_text):
        raise PermissionError("RF-HYB-06_PROMPT_INJECTION_DETECTED in external agent handoff JSON")
    parsed = json.loads(raw_text)
    if any(contains_injection_marker(text) for text in _iter_json_strings(parsed)):
        raise PermissionError("RF-HYB-06_PROMPT_INJECTION_DETECTED in external agent handoff JSON")
    for finding in parsed.get("findings", []):
        if finding.get("classification") == "CONFIRMED_DATA_BREACH" and not finding.get("measured_access_log_hash"):
            raise PermissionError("F57_EPISTEMIC_GATE: CONFIRMED_DATA_BREACH requires measured_access_log_hash")
    return parsed
