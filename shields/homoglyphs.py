"""
CompliAhead Confusable Homoglyph Pre-NFKD Skeleton Detector & Compound Brand Token Expander (`shields/homoglyphs.py`).

Detects Fullwidth (`Ｃｌａｕｄｅ`), Mathematical Alphanumeric (`𝐂𝐥𝐚𝐮𝐝𝐞`), NFC/NFD combining diacritical
marks (`Cláude` / `Cla\u0301ude`), zero-width format characters, and cross-script Cyrillic/Greek/Cherokee/IPA
confusables BEFORE NFKD stripping, then expands camelCase, PascalCase, leetspeak, and generic-affix compounds.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

inferred_anger_or_yelling: bool = False

CONFUSABLE_CHAR_MAP: dict[str, str] = {
    "\u0430": "a", "\u0410": "A", "\u0432": "b", "\u0412": "B", "\u0435": "e", "\u0415": "E",
    "\u0456": "i", "\u0406": "I", "\u0458": "j", "\u043a": "k", "\u041a": "K", "\u043c": "m",
    "\u041c": "M", "\u043d": "h", "\u041d": "H", "\u043e": "o", "\u041e": "O", "\u0440": "p",
    "\u0420": "P", "\u0441": "c", "\u0421": "C", "\u0442": "t", "\u0422": "T", "\u0443": "y",
    "\u0423": "Y", "\u0445": "x", "\u0425": "X", "\u0455": "s", "\u03b1": "a", "\u0391": "A",
    "\u03b2": "b", "\u0392": "B", "\u03b5": "e", "\u0395": "E", "\u03b9": "i", "\u0399": "I",
    "\u03ba": "k", "\u039a": "K", "\u03bc": "m", "\u03bd": "v", "\u03bf": "o", "\u039f": "O",
    "\u03c1": "p", "\u03a1": "P", "\u03c4": "t", "\u03a4": "T", "\u03c5": "u", "\u03c7": "x",
    "\u03f2": "c", "\u03f9": "C", "\u0131": "i", "\u0142": "l", "\u0141": "L", "\u04bb": "h",
    "\u00f8": "o", "\u00d8": "O", "\u0111": "d", "\u0110": "D", "\u0127": "h", "\u0126": "H",
    "\u0251": "a", "\u025b": "e", "\u0261": "g", "\u0269": "i", "\u026a": "i", "\u027e": "r",
    "\u0280": "R", "\u0299": "B", "\u029c": "H", "\u1d00": "A", "\u1d04": "C", "\u1d07": "E",
    "\u1d0f": "O", "\u13aa": "A", "\u13cf": "b", "\u13df": "C", "\u13ac": "E", "\u13c6": "G",
    "\u13bb": "H", "\u13c2": "h", "\u13dd": "L", "\u13b7": "M", "\u13be": "P", "\u13d2": "R",
    "\u13da": "S", "\u13a2": "T", "\u13d9": "V", "\u13ef": "W", "\u13a9": "Y", "\u13c3": "Z",
}
_LEET_MAP = str.maketrans("013457", "oieast")
_TRACKED_SCRIPTS: tuple[str, ...] = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "CHEROKEE")

CAMEL_PART_RE: re.Pattern[str] = re.compile(r"[A-Z]+(?=[A-Z][a-z]|\d|\b)|[A-Z]?[a-z]+|\d+")
GENERIC_PREFIXES: tuple[str, ...] = ("my", "get", "use", "try", "the", "our", "hey")
GENERIC_SUFFIXES: tuple[str, ...] = (
    "compliance", "assistant", "copilot", "studio", "helper", "agents", "agent",
    "cloud", "suite", "tools", "tool", "apps", "app", "bot", "pro", "hub",
    "labs", "lab", "gate", "sync", "flow", "desk", "plus", "cli", "sdk", "kit",
    "hq", "dev", "io", "ai",
)
DISCLAIMED_SPLIT_WORDS: frozenset[str] = frozenset(
    {
        *GENERIC_PREFIXES,
        *GENERIC_SUFFIXES,
        "open", "chat", "one", "trust", "comply", "advantage", "norm", "mid", "journey",
        "run", "way", "video", "voice", "audio", "data", "code", "web", "net", "tech", "grid", "ledger",
    }
)


def _record_script(ch: str, scripts: set[str]) -> None:
    uname = unicodedata.name(ch, "")
    for sc in _TRACKED_SCRIPTS:
        if sc in uname:
            scripts.add(sc)
            return


def detect_confusable_homoglyphs(label: str) -> dict[str, Any]:
    """Inspect raw codepoints BEFORE NFKD stripping to catch Fullwidth, Math Bold, combining & script spoofs."""
    raw = str(label or "")
    scripts: set[str] = set()
    skeleton_chars: list[str] = []
    replaced_positions: list[dict[str, str]] = []

    for ch in raw:
        cat = unicodedata.category(ch)
        if cat == "Cf" or ord(ch) in (0x180E, 0xFEFF):
            replaced_positions.append({"char": ch, "codepoint": f"U+{ord(ch):04X}", "skeleton": ""})
            continue
        if unicodedata.combining(ch) or cat.startswith("M"):
            replaced_positions.append({"char": ch, "codepoint": f"U+{ord(ch):04X}", "skeleton": ""})
            continue

        _record_script(ch, scripts)
        if ch in CONFUSABLE_CHAR_MAP:
            mapped = CONFUSABLE_CHAR_MAP[ch]
            skeleton_chars.append(mapped)
            replaced_positions.append({"char": ch, "codepoint": f"U+{ord(ch):04X}", "skeleton": mapped})
            continue

        nfkd = unicodedata.normalize("NFKD", ch)
        base_parts: list[str] = []
        for sub in nfkd:
            if unicodedata.combining(sub) or unicodedata.category(sub).startswith("M"):
                continue
            if unicodedata.category(sub) == "Cf" or ord(sub) in (0x180E, 0xFEFF):
                continue
            _record_script(sub, scripts)
            base_parts.append(CONFUSABLE_CHAR_MAP.get(sub, sub))

        mapped_str = "".join(base_parts)
        skeleton_chars.append(mapped_str)
        if mapped_str != ch:
            replaced_positions.append({"char": ch, "codepoint": f"U+{ord(ch):04X}", "skeleton": mapped_str})

    skeleton = "".join(skeleton_chars)
    is_confusable = bool(replaced_positions) or len(scripts) > 1
    return {
        "original": label,
        "ascii_skeleton": skeleton,
        "scripts_detected": sorted(scripts),
        "is_confusable_homoglyph": is_confusable,
        "confusable_substitutions": replaced_positions,
    }


def expand_brand_tokens(probe_brand: str) -> list[str]:
    """Expand whitespace/hyphen, camelCase, PascalCase, leetspeak, and generic-affix compound brand tokens."""
    seen: list[str] = []

    def _add(tok: str, *, is_split_subword: bool = False) -> None:
        if len(tok) < 4:
            return
        if is_split_subword and tok.casefold() in DISCLAIMED_SPLIT_WORDS:
            return
        if tok.casefold() not in {x.casefold() for x in seen}:
            seen.append(tok)

    raw_tokens = [tok for tok in re.split(r"[\s_\-./]+", probe_brand) if tok] or [probe_brand]
    for tok in raw_tokens:
        _add(tok, is_split_subword=False)
        if any(c.isalpha() for c in tok) and any(c.isdigit() for c in tok):
            _add(tok.translate(_LEET_MAP), is_split_subword=False)
        parts = CAMEL_PART_RE.findall(tok)
        if len(parts) > 1:
            for p in parts:
                _add(p, is_split_subword=True)
            for i in range(len(parts) - 1):
                _add(parts[i] + parts[i + 1], is_split_subword=True)
        cur = tok
        changed = True
        while changed and len(cur) >= 4:
            changed = False
            low = cur.casefold()
            for pref in GENERIC_PREFIXES:
                if low.startswith(pref) and len(cur) - len(pref) >= 4:
                    cur = cur[len(pref) :]
                    _add(cur, is_split_subword=True)
                    changed = True
                    break
            low = cur.casefold()
            for suf in GENERIC_SUFFIXES:
                if low.endswith(suf) and len(cur) - len(suf) >= 4:
                    cur = cur[: -len(suf)]
                    _add(cur, is_split_subword=True)
                    changed = True
                    break
    return seen or [probe_brand]
