"""
Nomos-42 Phase 6 Pillar 4: Phonetic IPA, Soundex, Metaphone, MRA & Edit Distance Algorithms.

Dual-mode (optional accelerated + pure-stdlib fallback) phonetic distance metrics (F10).
"""

from __future__ import annotations

import importlib
import re
from typing import Any

from shields.phonetics_tables import IPA_21_FEATURES, _MULTI_PHONES, _SOUNDEX_MAP

inferred_anger_or_yelling: bool = False
MAX_PHONETIC_INPUT_CHARS: int = 128


def _clamp_word(word: str) -> str:
    return str(word or "")[:MAX_PHONETIC_INPUT_CHARS]


def _probe_optional_backends() -> dict[str, Any]:
    mods: dict[str, Any] = {}
    for name in ("jellyfish", "rapidfuzz"):
        try:
            mods[name] = importlib.import_module(name)
        except ModuleNotFoundError:
            mods[name] = None
    return mods


def american_soundex(word: str) -> str:
    """Compute NARA/USPTO 4-character American Soundex code."""
    w = _clamp_word(word)
    letters = [ch.upper() for ch in w if ch.isascii() and ch.isalpha()]
    if not letters:
        return "0000"
    first = letters[0]
    first_digit = first.translate(_SOUNDEX_MAP)
    prev_digit = first_digit if first_digit.isdigit() else ""
    out: list[str] = [first]
    for ch in letters[1:]:
        if ch in ("H", "W"):
            continue
        if ch in ("A", "E", "I", "O", "U", "Y"):
            prev_digit = ""
            continue
        digit = ch.translate(_SOUNDEX_MAP)
        if digit.isdigit() and digit != prev_digit:
            out.append(digit)
            prev_digit = digit
            if len(out) == 4:
                break
    return ("".join(out) + "000")[:4]


def metaphone_code(word: str) -> str:
    """Compute Lawrence Philips Metaphone phonetic key."""
    s = "".join(ch.upper() for ch in _clamp_word(word) if ch.isascii() and ch.isalpha())
    if not s:
        return ""
    if s[:2] in ("KN", "GN", "PN", "AE", "WR"):
        s = s[1:]
    elif s[0] == "X":
        s = "S" + s[1:]
    elif s[:2] == "WH":
        s = "W" + s[2:]

    res: list[str] = []
    n, i = len(s), 0
    while i < n:
        c = s[i]
        nxt = s[i + 1] if i + 1 < n else ""
        nxt2 = s[i + 2] if i + 2 < n else ""
        prev = s[i - 1] if i > 0 else ""
        if c != "C" and i > 0 and c == prev:
            i += 1
            continue
        if c in "AEIOU":
            if i == 0:
                res.append(c)
        elif c == "B":
            if not (i == n - 1 and prev == "M"):
                res.append("B")
        elif c == "C":
            if nxt == "H" or (nxt == "I" and nxt2 == "A"):
                res.append("X")
                i += 1
            elif nxt in "IEY":
                res.append("S")
            elif nxt != "K":
                res.append("K")
        elif c == "D":
            if nxt == "G" and nxt2 in "EIY":
                res.append("J")
                i += 2
            else:
                res.append("T")
        elif c == "G":
            if nxt == "H" and (i + 2 == n or nxt2 not in "AEIOU"):
                i += 1
            elif nxt == "N" and i + 1 == n - 1:
                pass
            elif nxt in "IEY":
                res.append("J")
            else:
                res.append("K")
        elif c == "H":
            if i == 0 or (prev not in "CSPTG" and nxt in "AEIOU"):
                res.append("H")
        elif c in "FJLMNR":
            res.append(c)
        elif c == "K":
            if prev != "C":
                res.append("K")
        elif c == "P":
            if nxt == "H":
                res.append("F")
                i += 1
            else:
                res.append("P")
        elif c == "Q":
            res.append("K")
        elif c == "S":
            if nxt == "H" or (nxt == "I" and nxt2 in "OA"):
                res.append("X")
                i += 1
            else:
                res.append("S")
        elif c == "T":
            if nxt == "I" and nxt2 in "OA":
                res.append("X")
            elif nxt == "H":
                res.append("0")
                i += 1
            elif nxt == "C" and nxt2 == "H":
                pass
            else:
                res.append("T")
        elif c == "V":
            res.append("F")
        elif c in "WY":
            if nxt in "AEIOU":
                res.append(c)
        elif c == "X":
            res.extend(("K", "S"))
        elif c == "Z":
            res.append("S")
        i += 1
    return "".join(res)


def uspto_mra_codex(word: str) -> str:
    """Compute Match Rating Approach (MRA) 6-character codex."""
    s = "".join(ch.upper() for ch in _clamp_word(word) if ch.isascii() and ch.isalpha())
    if not s:
        return ""
    no_vowels = s[0] + "".join(ch for ch in s[1:] if ch not in "AEIOU")
    dedup: list[str] = []
    for ch in no_vowels:
        if not dedup or dedup[-1] != ch:
            dedup.append(ch)
    collapsed = "".join(dedup)
    return (collapsed[:3] + collapsed[-3:]) if len(collapsed) > 6 else collapsed


def uspto_mra_compare(a: str, b: str) -> dict[str, Any]:
    """Compare two strings using Western Airlines / USPTO Match Rating Approach."""
    c1, c2 = uspto_mra_codex(a), uspto_mra_codex(b)
    if not c1 or not c2 or abs(len(c1) - len(c2)) >= 3:
        return {"codex_a": c1, "codex_b": c2, "matched": False, "rating": 0}
    total_len = len(c1) + len(c2)
    min_rating = 5 if total_len <= 4 else (4 if total_len <= 7 else (3 if total_len <= 11 else 2))
    l1, l2 = list(c1), list(c2)
    idx = 0
    while idx < len(l1) and idx < len(l2):
        if l1[idx] == l2[idx]:
            l1.pop(idx)
            l2.pop(idx)
        else:
            idx += 1
    r1, r2 = list(reversed(l1)), list(reversed(l2))
    idx = 0
    while idx < len(r1) and idx < len(r2):
        if r1[idx] == r2[idx]:
            r1.pop(idx)
            r2.pop(idx)
        else:
            idx += 1
    rating = 6 - max(len(r1), len(r2))
    return {"codex_a": c1, "codex_b": c2, "matched": rating >= min_rating, "rating": rating, "minimum": min_rating}


def jaro_winkler_similarity(s1: str, s2: str, prefix_weight: float = 0.1) -> float:
    """Compute exact Jaro-Winkler string similarity in [0.0, 1.0]."""
    a, b = _clamp_word(s1).casefold(), _clamp_word(s2).casefold()
    if a == b:
        return 1.0
    la, lb = len(a), len(b)
    if la == 0 or lb == 0:
        return 0.0
    match_dist = max(0, max(la, lb) // 2 - 1)
    a_m = [False] * la
    b_m = [False] * lb
    matches = 0
    for i in range(la):
        lo = max(0, i - match_dist)
        hi = min(i + match_dist + 1, lb)
        for j in range(lo, hi):
            if not b_m[j] and a[i] == b[j]:
                a_m[i] = b_m[j] = True
                matches += 1
                break
    if matches == 0:
        return 0.0
    k = 0
    transpositions = 0
    for i in range(la):
        if a_m[i]:
            while not b_m[k]:
                k += 1
            if a[i] != b[k]:
                transpositions += 1
            k += 1
    jaro = (matches / la + matches / lb + (matches - transpositions / 2.0) / matches) / 3.0
    prefix = 0
    for ch1, ch2 in zip(a[:4], b[:4]):
        if ch1 == ch2:
            prefix += 1
        else:
            break
    return jaro + prefix * prefix_weight * (1.0 - jaro)


def damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """Compute Optimal String Alignment / Damerau-Levenshtein edit distance with transpositions."""
    a, b = _clamp_word(s1).casefold(), _clamp_word(s2).casefold()
    la, lb = len(a), len(b)
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + 1)
    return dp[la][lb]


def word_to_ipa_phones(word: str) -> list[str]:
    """Transduce English brand orthography into IPA phoneme symbols for articulatory distance."""
    raw = re.sub(r"[^A-Za-z]", "", _clamp_word(word))
    if not raw:
        return []
    has_trailing_ai_acronym = len(raw) > 2 and raw.endswith(("AI", "Ai"))
    core = raw[:-2].lower() if has_trailing_ai_acronym else raw.lower()

    phones: list[str] = []
    i, n = 0, len(core)
    while i < n:
        rem = core[i:]
        matched_multi = False
        if rem == "ah":
            phones.append("ə")
            i += 2
            continue
        for prefixes, sym, advance in _MULTI_PHONES:
            if rem.startswith(prefixes):
                phones.append(sym)
                i += advance
                matched_multi = True
                break
        if matched_multi:
            continue
        if rem.startswith("qu"):
            phones.extend(("k", "w"))
            i += 2
            continue

        c = core[i]
        nxt = core[i + 1] if i + 1 < n else ""
        if i > 0 and c == core[i - 1] and c not in "aeiou":
            i += 1
            continue
        if c == "e" and i == n - 1 and n > 2:
            i += 1
            continue
        if c == "a":
            phones.append("ə" if i == n - 1 else "æ")
        elif c == "e":
            phones.append("ə" if (i > 0 and nxt in ("n", "r", "l")) else "ɛ")
        elif c == "i":
            phones.append("i" if i == n - 1 else "ɪ")
        elif c == "o":
            phones.append("ɔ" if nxt == "r" else "oʊ")
        elif c == "u":
            phones.append("ə")
        elif c == "y":
            phones.append("i" if i == n - 1 else "j")
        elif c == "c":
            phones.append("s" if nxt in "eiy" else "k")
        elif c == "g":
            phones.append("dʒ" if nxt in "eiy" else "g")
        elif c == "j":
            phones.append("dʒ")
        elif c == "r":
            phones.append("ɹ")
        elif c == "x":
            phones.extend(("k", "s"))
        elif c in IPA_21_FEATURES:
            phones.append(c)
        i += 1

    if has_trailing_ai_acronym:
        phones.extend(("eɪ", "aɪ"))
    return phones


def ipa_phonetic_feature_distance(word_a: str, word_b: str) -> float:
    """Compute normalized [0.0, 1.0] 21-feature articulatory IPA dynamic-programming distance."""
    pa, pb = word_to_ipa_phones(word_a), word_to_ipa_phones(word_b)
    if not pa and not pb:
        return 0.0
    if not pa or not pb:
        return 1.0
    la, lb = len(pa), len(pb)
    indel = 0.35
    dp = [[0.0] * (lb + 1) for _ in range(la + 1)]
    for i in range(1, la + 1):
        dp[i][0] = i * indel
    for j in range(1, lb + 1):
        dp[0][j] = j * indel
    for i in range(1, la + 1):
        fa = IPA_21_FEATURES[pa[i - 1]]
        for j in range(1, lb + 1):
            fb = IPA_21_FEATURES[pb[j - 1]]
            sub_cost = sum(abs(x - y) for x, y in zip(fa, fb)) / 42.0
            dp[i][j] = min(dp[i - 1][j] + indel, dp[i][j - 1] + indel, dp[i - 1][j - 1] + sub_cost)
    return min(1.0, dp[la][lb] / max(la, lb))
