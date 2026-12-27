"""
CompliAhead Phase 6 Pillar 4: Brand Trademark Clearance, Confusable Homoglyphs & Surface Scoping (F10, F13, F20).
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Sequence

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from shields.homoglyphs import (
    CAMEL_PART_RE,
    CONFUSABLE_CHAR_MAP,
    DISCLAIMED_SPLIT_WORDS,
    GENERIC_PREFIXES,
    GENERIC_SUFFIXES,
    _LEET_MAP,
    detect_confusable_homoglyphs,
    expand_brand_tokens,
)
from shields.phonetics import (
    _probe_optional_backends,
    american_soundex,
    damerau_levenshtein_distance,
    ipa_phonetic_feature_distance,
    jaro_winkler_similarity,
    metaphone_code,
    uspto_mra_compare,
)

inferred_anger_or_yelling: bool = False

DEFAULT_PROTECTED_AI_MARKS: tuple[str, ...] = (
    "Claude",
    "OpenAI",
    "ChatGPT",
    "Sora",
    "Gemini",
    "Midjourney",
    "Runway",
    "Anthropic",
    "Perplexity",
    "Nomos",
    "NormAi",
    "ComplyAdvantage",
    "Vanta",
    "Drata",
    "OneTrust",
)

__all__ = [
    "CAMEL_PART_RE",
    "CONFUSABLE_CHAR_MAP",
    "DEFAULT_PROTECTED_AI_MARKS",
    "DISCLAIMED_SPLIT_WORDS",
    "GENERIC_PREFIXES",
    "GENERIC_SUFFIXES",
    "TrademarkClearanceContract",
    "_LEET_MAP",
    "detect_confusable_homoglyphs",
    "evaluate_brand_trademark_clearance",
    "evaluate_brand_trademark_clearance_typed",
    "expand_brand_tokens",
    "extract_brand_surfaces",
    "inferred_anger_or_yelling",
]


@dataclass(frozen=True)
class TrademarkClearanceContract:
    cleared: bool
    engine_mode: str
    inspected_brand_surfaces: tuple[dict[str, str], ...]
    findings: tuple[dict[str, Any], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cleared": self.cleared,
            "legal_clearance": "NOT_PERFORMED",
            "engine_mode": self.engine_mode,
            "inspected_brand_surfaces": list(self.inspected_brand_surfaces),
            "findings": list(self.findings),
        }


def load_local_protected_marks(workspace_root: Path | None) -> tuple[str, ...]:
    """Load optional local protected marks from `<ws>/.nomos42_data/trademarks/local_corpus.json` (no symlinks, bounded read)."""
    if workspace_root is None:
        return ()
    ws = Path(workspace_root)
    d1, d2 = ws / ".nomos42_data", ws / ".nomos42_data" / "trademarks"
    corpus = d2 / "local_corpus.json"
    for p in (d1, d2, corpus):
        try:
            if stat.S_ISLNK(p.lstat().st_mode):
                return ()
        except OSError:
            return ()
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        with os.fdopen(os.open(corpus, flags), "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                return ()
            raw_bytes = fh.read(262_145)
        if len(raw_bytes) > 262_144:
            return ()
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return ()
    raw_items = parsed if isinstance(parsed, list) else (parsed.get("marks") if isinstance(parsed, dict) else None)
    if not isinstance(raw_items, list):
        return ()
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_items[:2000]:
        if isinstance(item, str):
            val = item.strip()
            if val and len(val) <= 80 and val.casefold() not in seen:
                seen.add(val.casefold())
                out.append(val)
    return tuple(out)


def extract_brand_surfaces(workspace_files: dict[str, str] | Path) -> list[dict[str, str]]:
    """Extract brand names strictly from public brand surfaces (0 internal code-variable false positives — F13)."""
    files_map: dict[str, str] = {}
    if isinstance(workspace_files, Path):
        for rel in ("package.json", "pyproject.toml", "README.md", "Info.plist", "app.json"):
            p = workspace_files / rel
            if p.is_file() and not p.is_symlink():
                files_map[rel] = p.read_text(encoding="utf-8", errors="replace")
    else:
        files_map = dict(workspace_files)

    surfaces: list[dict[str, str]] = []
    for path_str, content in files_map.items():
        base = Path(path_str).name
        if base == "package.json":
            try:
                data = json.loads(content)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            for k in ("name", "displayName", "productName"):
                if isinstance(data.get(k), str) and data[k].strip():
                    surfaces.append({"surface": f"package.json:{k}", "brand": data[k].strip().lstrip("@").split("/")[-1]})
        elif base == "pyproject.toml":
            parsed_toml = False
            if tomllib is not None:
                try:
                    toml_doc = tomllib.loads(content)
                    proj_nm = (toml_doc.get("project") or {}).get("name")
                    poetry_nm = ((toml_doc.get("tool") or {}).get("poetry") or {}).get("name")
                    for nm_val in (proj_nm, poetry_nm):
                        if isinstance(nm_val, str) and nm_val.strip():
                            surfaces.append({"surface": "pyproject.toml:name", "brand": nm_val.strip()})
                            parsed_toml = True
                            break
                except ValueError:
                    parsed_toml = False
            if not parsed_toml:
                m = re.search(r'(?m)^\s*name\s*=\s*["\']([^"\']+)["\']', content)
                if m:
                    surfaces.append({"surface": "pyproject.toml:name", "brand": m.group(1).strip()})
        elif base.lower() == "readme.md":
            m = re.search(r"(?m)^#\s+([^\n#]+)", content)
            if m:
                surfaces.append({"surface": "README.md:H1", "brand": m.group(1).strip()})
        elif base == "Info.plist":
            upper_pl = content.upper()
            if "<!ENTITY" in upper_pl or ("<!DOCTYPE" in upper_pl and "[" in upper_pl):
                raise ValueError("XML entity / internal DTD subset prohibited in Info.plist")
            try:
                pl = plistlib.loads(content.encode("utf-8"))
            except (plistlib.InvalidFileException, ValueError, KeyError):
                continue
            if not isinstance(pl, dict):
                continue
            for k in ("CFBundleDisplayName", "CFBundleName"):
                if isinstance(pl.get(k), str) and pl[k].strip():
                    surfaces.append({"surface": f"Info.plist:{k}", "brand": pl[k].strip()})
        elif base == "app.json":
            try:
                data = json.loads(content)
            except ValueError:
                continue
            if not isinstance(data, dict):
                continue
            nm = data.get("name") or (data.get("expo") or {}).get("name")
            if isinstance(nm, str) and nm.strip():
                surfaces.append({"surface": "app.json:name", "brand": nm.strip()})
    return surfaces


def evaluate_brand_trademark_clearance_typed(
    workspace_files: dict[str, str] | Path,
    protected_marks: Sequence[str] = DEFAULT_PROTECTED_AI_MARKS,
    rdap_registry: dict[str, dict[str, Any]] | None = None,
    likeness_contract: dict[str, Any] | None = None,
) -> TrademarkClearanceContract:
    """Run full brand-surface clearance returning a frozen TrademarkClearanceContract (F10, F13, F20)."""
    backends = _probe_optional_backends()
    if isinstance(workspace_files, Path) and protected_marks is DEFAULT_PROTECTED_AI_MARKS:
        extra = load_local_protected_marks(workspace_files)
        if extra:
            seen_marks = {m.casefold() for m in DEFAULT_PROTECTED_AI_MARKS}
            protected_marks = DEFAULT_PROTECTED_AI_MARKS + tuple(m for m in extra if m.casefold() not in seen_marks)
    surfaces = extract_brand_surfaces(workspace_files)
    findings: list[dict[str, Any]] = []

    for item in surfaces:
        raw_brand = item["brand"]
        homo = detect_confusable_homoglyphs(raw_brand)
        probe_brand = homo["ascii_skeleton"]
        tokens = expand_brand_tokens(probe_brand)

        for mark in protected_marks:
            for tok in tokens:
                ipa_dist = ipa_phonetic_feature_distance(tok, mark)
                jw = jaro_winkler_similarity(tok, mark)
                dl = damerau_levenshtein_distance(tok, mark)
                meta_eq = bool(metaphone_code(tok) and metaphone_code(tok) == metaphone_code(mark))
                sdx_eq = american_soundex(tok) == american_soundex(mark)
                mra = uspto_mra_compare(tok, mark)

                if homo["is_confusable_homoglyph"] and tok.casefold() == mark.casefold():
                    findings.append({
                        "code": "F10_HOMOGLYPH_TRADEMARK_SPOOF",
                        "severity": "CRITICAL",
                        "surface": item["surface"],
                        "candidate": raw_brand,
                        "conflicted_mark": mark,
                        "ipa_distance": round(ipa_dist, 4),
                    })
                    break
                if (
                    ipa_dist <= 0.06
                    or (ipa_dist <= 0.14 and jw >= 0.65 and (sdx_eq or meta_eq or mra["matched"]))
                    or (meta_eq and jw >= 0.78)
                    or (dl <= 1 and len(mark) >= 4)
                ):
                    findings.append({
                        "code": "F10_PHONETIC_OR_ORTHOGRAPHIC_TRADEMARK_CONFLICT",
                        "severity": "HIGH",
                        "surface": item["surface"],
                        "candidate": raw_brand,
                        "conflicted_mark": mark,
                        "ipa_distance": round(ipa_dist, 4),
                        "jaro_winkler": round(jw, 4),
                        "soundex_match": sdx_eq,
                        "metaphone_match": meta_eq,
                        "mra_matched": mra["matched"],
                    })
                    break

        if rdap_registry:
            slug = re.sub(r"[^a-z0-9]", "", probe_brand.casefold())
            for tld in (".com", ".ai", ".io"):
                dom = f"{slug}{tld}"
                rec = rdap_registry.get(dom)
                if isinstance(rec, dict) and rec.get("status") == "active" and not rec.get("owned_by_deployer", False):
                    findings.append({
                        "code": "F10_RDAP_ACTIVE_DOMAIN_COLLISION",
                        "severity": "WARN",
                        "surface": item["surface"],
                        "domain": dom,
                    })

    if isinstance(likeness_contract, dict):
        consent_ok = bool(
            likeness_contract.get("talent_consent_signed")
            and likeness_contract.get("counsel_or_guild_represented")
            and likeness_contract.get("commercial_scope_authorized")
        )
        if not consent_ok:
            findings.append({
                "code": "F20_STUDIO_SHIELD_TALENT_LIKENESS_UNCONSENTED",
                "severity": "CRITICAL",
                "message": "Synthetic voice/likeness clone lacks signed talent agreement and CA AB 2602 / ELVIS Act representation.",
            })

    cleared = not any(f["severity"] in ("HIGH", "CRITICAL") for f in findings)
    engine_mode = "Mode_A_optional_accel" if any(backends.values()) else "Mode_B_pure_stdlib"
    return TrademarkClearanceContract(
        cleared=cleared,
        engine_mode=engine_mode,
        inspected_brand_surfaces=tuple(surfaces),
        findings=tuple(findings),
    )


def evaluate_brand_trademark_clearance(
    workspace_files: dict[str, str] | Path,
    protected_marks: Sequence[str] = DEFAULT_PROTECTED_AI_MARKS,
    rdap_registry: dict[str, dict[str, Any]] | None = None,
    likeness_contract: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run full brand-surface phonetic, homoglyph, RDAP domain, and Studio-Shield likeness clearance (F10, F13, F20)."""
    return evaluate_brand_trademark_clearance_typed(
        workspace_files,
        protected_marks=protected_marks,
        rdap_registry=rdap_registry,
        likeness_contract=likeness_contract,
    ).to_dict()
