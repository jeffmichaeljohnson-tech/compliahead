"""
Nomos-42 Phase 6 Pillar 4: Codebase-to-Legal Policy Drift Gate & OpenRouter ZDR Pinning (F17).

Scans Python AST imports and JS/TS/JSON/config files for AI model vendors, biometric capture,
voice recording, vector databases, unconsented telemetry trackers (loaded dynamically from
standards/domain_rules.json), and OpenRouter zdr: true + quantizations pinning, then diffs
actual codebase data practices against /terms, /privacy, /subprocessors, and /ai-disclosure.
"""

from __future__ import annotations

import ast
import json
import os
import re
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

inferred_anger_or_yelling: bool = False

WORKSPACE_ROOT = Path(__file__).resolve().parents[1]
MAX_SCAN_FILE_BYTES: int = 2 * 1024 * 1024  # 2 MiB file size cap
PRUNED_SCAN_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".nomos42_data",
        ".compliahead_data",
    }
)

AI_VENDOR_PATTERNS: dict[str, re.Pattern[str]] = {
    "openai": re.compile(r"\b(?:openai|gpt-4|gpt-5|o1-|o3-)\b", re.IGNORECASE),
    "anthropic": re.compile(r"\b(?:anthropic|claude-3|claude-4)\b", re.IGNORECASE),
    "gemini": re.compile(r"\b(?:vertexai|generativeai|gemini-1\.5|gemini-2)\b", re.IGNORECASE),
    "mistral": re.compile(r"\bmistralai\b|\bmistral-large\b", re.IGNORECASE),
    "cohere": re.compile(r"\bcohere\b", re.IGNORECASE),
    "elevenlabs": re.compile(r"\belevenlabs\b", re.IGNORECASE),
    "deepgram": re.compile(r"\bdeepgram\b", re.IGNORECASE),
    "replicate": re.compile(r"\breplicate\b", re.IGNORECASE),
    "openrouter": re.compile(r"\bopenrouter(?:\.ai)?\b", re.IGNORECASE),
    "vapi": re.compile(r"\bvapi\b", re.IGNORECASE),
    "retell": re.compile(r"\bretell\b", re.IGNORECASE),
    "runway": re.compile(r"\brunwayml\b", re.IGNORECASE),
}

VECTOR_DB_PATTERNS: dict[str, re.Pattern[str]] = {
    "pinecone": re.compile(r"\bpinecone\b", re.IGNORECASE),
    "weaviate": re.compile(r"\bweaviate\b", re.IGNORECASE),
    "qdrant": re.compile(r"\bqdrant(?:_client)?\b", re.IGNORECASE),
    "milvus": re.compile(r"\b(?:py)?milvus\b", re.IGNORECASE),
    "chromadb": re.compile(r"\bchromadb\b", re.IGNORECASE),
    "pgvector": re.compile(r"\bpgvector\b", re.IGNORECASE),
}

BIOMETRIC_RE = re.compile(
    r"\b(?:face_recognition|mediapipe|deepface|voiceprint|speaker_embedding|face_landmarks|biometric_template)\b",
    re.IGNORECASE,
)
VOICE_RECORDING_RE = re.compile(
    r"\b(?:MediaRecorder|recordingEnabled|record_call|Twilio\.Voice|live_audio_capture|vapi|retell)\b",
    re.IGNORECASE,
)


class _PlainTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def _strip_markup(raw: str) -> str:
    if "<" in raw and ">" in raw:
        p = _PlainTextExtractor()
        p.feed(raw)
        return " ".join(p.parts).casefold()
    return raw.casefold()


def _load_blocked_telemetry_domains(rules_path: Path | None = None) -> tuple[str, ...]:
    target = rules_path or (WORKSPACE_ROOT / "standards" / "domain_rules.json")
    if not target.is_file():
        return ()
    data = json.loads(target.read_text(encoding="utf-8"))
    domains = (data.get("oversight_audit_and_telemetry") or {}).get("blocked_telemetry_domains") or []
    return tuple(str(d).strip().casefold() for d in domains if str(d).strip())


def _extract_python_ast_imports(src: str) -> set[str]:
    mods: set[str] = set()
    try:
        tree = ast.parse(src)
    except SyntaxError:
        return mods
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mods.add(alias.name.split(".")[0].casefold())
        elif isinstance(node, ast.ImportFrom) and node.module:
            mods.add(node.module.split(".")[0].casefold())
    return mods


def _check_openrouter_hygiene(src: str, file_label: str) -> list[dict[str, str]]:
    if not AI_VENDOR_PATTERNS["openrouter"].search(src):
        return []
    issues: list[dict[str, str]] = []
    has_zdr = bool(re.search(r'["\']?zdr["\']?\s*:\s*(?:true|True)\b', src))
    has_quant = bool(re.search(r'["\']?quantizations["\']?\s*:\s*\[[^\]]+\]', src))
    if not has_zdr or not has_quant:
        missing = [k for k, ok in (("zdr: true", has_zdr), ("quantizations pin", has_quant)) if not ok]
        issues.append({
            "file": file_label,
            "code": "F17_OPENROUTER_UNPINNED_ZDR_OR_QUANTIZATION",
            "severity": "CRITICAL",
            "message": f"OpenRouter invocation in '{file_label}' missing {', '.join(missing)}.",
        })
    return issues


def extract_codebase_data_practices(
    workspace_files: dict[str, str] | Path,
    rules_path: Path | None = None,
) -> dict[str, Any]:
    """Extract AI vendors, biometric capture, voice recording, vector DBs, and OpenRouter hygiene."""
    files_map: dict[str, str] = {}
    if isinstance(workspace_files, Path):
        if workspace_files.is_dir() and not workspace_files.is_symlink():
            for dirpath, dirnames, filenames in os.walk(workspace_files, followlinks=False):
                cur_dir = Path(dirpath)
                dirnames[:] = sorted(
                    d for d in dirnames if d not in PRUNED_SCAN_DIRS and not (cur_dir / d).is_symlink()
                )
                for fname in sorted(filenames):
                    p = cur_dir / fname
                    if p.is_symlink() or not p.is_file():
                        continue
                    if p.suffix.lower() not in (".py", ".ts", ".tsx", ".js", ".json", ".toml", ".yaml", ".yml"):
                        continue
                    try:
                        if p.stat().st_size > MAX_SCAN_FILE_BYTES:
                            continue
                    except OSError:
                        continue
                    rel = p.relative_to(workspace_files).as_posix()
                    files_map[rel] = p.read_text(encoding="utf-8", errors="replace")
    else:
        files_map = {
            k: v for k, v in workspace_files.items() if isinstance(v, str) and len(v.encode("utf-8", errors="replace")) <= MAX_SCAN_FILE_BYTES
        }

    vendors: set[str] = set()
    vector_dbs: set[str] = set()
    biometric_files: list[str] = []
    voice_files: list[str] = []
    telemetry_hits: list[str] = []
    openrouter_issues: list[dict[str, str]] = []
    blocked_domains = _load_blocked_telemetry_domains(rules_path)

    for rel, content in files_map.items():
        ast_imports = _extract_python_ast_imports(content) if rel.endswith(".py") else set()
        for v_name, pat in AI_VENDOR_PATTERNS.items():
            if v_name in ast_imports or pat.search(content):
                vendors.add(v_name)
        for db_name, pat in VECTOR_DB_PATTERNS.items():
            if db_name in ast_imports or pat.search(content):
                vector_dbs.add(db_name)
        if BIOMETRIC_RE.search(content) or ("face_recognition" in ast_imports or "mediapipe" in ast_imports):
            biometric_files.append(rel)
        if VOICE_RECORDING_RE.search(content):
            voice_files.append(rel)
        openrouter_issues.extend(_check_openrouter_hygiene(content, rel))
        low = content.casefold()
        for dom in blocked_domains:
            if dom in low:
                telemetry_hits.append(f"{rel}:{dom}")

    return {
        "ai_vendors": sorted(vendors),
        "vector_databases": sorted(vector_dbs),
        "biometric_capture_detected": bool(biometric_files),
        "biometric_files": biometric_files,
        "voice_recording_detected": bool(voice_files),
        "voice_recording_files": voice_files,
        "openrouter_issues": openrouter_issues,
        "blocked_telemetry_hits": telemetry_hits,
    }


def verify_legal_policy_sync(
    workspace_files: dict[str, str] | Path,
    policy_docs: dict[str, str],
    rules_path: Path | None = None,
) -> dict[str, Any]:
    """Diff extracted codebase practices against /terms, /privacy, /subprocessors, and /ai-disclosure (F17)."""
    practices = extract_codebase_data_practices(workspace_files, rules_path=rules_path)
    norm_docs = {k.strip("/").lower(): _strip_markup(v) for k, v in policy_docs.items()}
    terms_txt = norm_docs.get("terms", "")
    privacy_txt = norm_docs.get("privacy", "")
    subproc_txt = norm_docs.get("subprocessors", "")
    ai_disc_txt = norm_docs.get("ai-disclosure", "") or norm_docs.get("ai_disclosure", "")

    findings: list[dict[str, str]] = list(practices["openrouter_issues"])

    if practices["blocked_telemetry_hits"]:
        findings.append({
            "code": "F17_BLOCKED_TELEMETRY_TRACKER_IN_CODEBASE",
            "severity": "CRITICAL",
            "message": f"Blocked third-party telemetry tracker(s) detected: {', '.join(practices['blocked_telemetry_hits'])}.",
        })

    if practices["ai_vendors"] and not ai_disc_txt.strip():
        findings.append({
            "code": "F17_MISSING_AI_DISCLOSURE_DOCUMENT",
            "severity": "HIGH",
            "message": "Codebase invokes AI model vendor(s) while /ai-disclosure document is missing or empty.",
        })

    combined_vendor_surface = f"{privacy_txt} {subproc_txt}"
    for vendor in practices["ai_vendors"]:
        if vendor not in combined_vendor_surface:
            findings.append({
                "code": "F17_UNDECLARED_AI_SUBPROCESSOR",
                "severity": "CRITICAL",
                "vendor": vendor,
                "message": f"AI vendor '{vendor}' active in codebase but undeclared in /privacy and /subprocessors.",
            })

    for vdb in practices["vector_databases"]:
        if vdb not in combined_vendor_surface and "embedding" not in privacy_txt and "vector" not in privacy_txt:
            findings.append({
                "code": "F17_UNDECLARED_VECTOR_DB_RETENTION",
                "severity": "HIGH",
                "vector_db": vdb,
                "message": f"Vector store '{vdb}' active in codebase without vector/embedding retention disclosure in /privacy.",
            })

    if practices["biometric_capture_detected"] and not ("biometric" in privacy_txt or "bipa" in privacy_txt):
        findings.append({
            "code": "F17_UNDECLARED_BIOMETRIC_CAPTURE",
            "severity": "CRITICAL",
            "message": "Biometric template/landmark capture detected in code without biometric/BIPA retention & consent policy in /privacy.",
        })

    if practices["voice_recording_detected"] and not (
        "voice" in privacy_txt or "call recording" in privacy_txt or "audio recording" in terms_txt
    ):
        findings.append({
            "code": "F17_UNDECLARED_VOICE_RECORDING",
            "severity": "CRITICAL",
            "message": "Live voice/audio recording active in code without voice recording disclosure in /privacy or /terms.",
        })

    return {
        "deployment_allowed": len(findings) == 0,
        "practices": practices,
        "findings": findings,
    }


def cli_check_legal_sync(target_dir: str | Path = ".") -> int:
    """CLI entrypoint for `./nomos legal-sync <target_dir>`."""
    import sys

    root = Path(target_dir).resolve()
    docs: dict[str, str] = {}
    for key, candidates in (
        ("privacy", ("PRIVACY.md", "docs/PRIVACY.md")),
        ("terms", ("TERMS.md", "docs/TERMS.md")),
        ("subprocessors", ("SUBPROCESSORS.md", "docs/SUBPROCESSORS.md")),
        ("ai-disclosure", ("AI_DISCLOSURE.md", "docs/AI_DISCLOSURE.md")),
    ):
        for rel in candidates:
            fp = root / rel
            if fp.is_file() and not fp.is_symlink():
                docs[key] = fp.read_text(encoding="utf-8", errors="ignore")
                break
    rep = verify_legal_policy_sync(root, docs)
    sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    return 0 if rep["deployment_allowed"] else 2

