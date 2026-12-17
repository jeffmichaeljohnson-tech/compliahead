"""
Nomos-42 Phase 6 Pillar 4: Shared Redaction, PII, Sliding Luhn (13..19) & Secret Scanning Primitives.

Pure-stdlib canonical patterns and algorithms for sovereign, zero-egress data sanitization.
"""

from __future__ import annotations

import math
import re
from collections import Counter

inferred_anger_or_yelling: bool = False

EMAIL_RE: re.Pattern[str] = re.compile(
    r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
)
SSN_RE: re.Pattern[str] = re.compile(
    r"\b\d{3}-\d{2}-\d{4}\b"
)
PHONE_RE: re.Pattern[str] = re.compile(
    r"(?<![\w+])(?:\+\d{1,3}[\s.\-]*)?(?:\(\d{3}\)|\b\d{3})[\s.\-]\d{3}[\s.\-]\d{4}\b"
)
CC_CANDIDATE_RE: re.Pattern[str] = re.compile(
    r"(?<!\d)(?:\d[ \-]?){12,18}\d(?!\d)"
)
_DIGIT_GROUP_RUN_RE: re.Pattern[str] = re.compile(r"\d+(?:[ \-]\d+)*")
_HEX_HASH_RE: re.Pattern[str] = re.compile(r"\b[0-9a-f]{40,64}\b", re.IGNORECASE)
TOKEN_CANDIDATE_RE: re.Pattern[str] = re.compile(
    r"\b[A-Za-z0-9_\-\+/=]{18,}\b"
)

SECRET_SCAN_REGEXES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("API_KEY_SK", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}")),
    ("STRIPE_LIVE_KEY", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE[\x20]KEY-----")),
)


def _luhn_checksum_ok(digits: list[int]) -> bool:
    if not any(d != 0 for d in digits):
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            dbl = d * 2
            total += dbl - 9 if dbl > 9 else dbl
        else:
            total += d
    return total % 10 == 0


def luhn_valid(raw: str, *, min_digits: int = 13, max_digits: int = 19) -> bool:
    """Validate a 13..19-digit payment card number using the Luhn mod-10 algorithm."""
    digits = [int(c) for c in raw if c.isdigit()]
    if not (min_digits <= len(digits) <= max_digits):
        return False
    return _luhn_checksum_ok(digits)


def luhn_valid_16(raw: str) -> bool:
    """Validate a 16-digit payment card number using the Luhn mod-10 algorithm."""
    return luhn_valid(raw, min_digits=16, max_digits=16)


def redact_luhn_windows(text: str, replacement: str = "[REDACTED_PAYMENT_CARD]") -> str:
    """Detect and redact Luhn-valid 13..19-digit payment cards via sliding group/digit windows."""
    hex_spans = [(m.start(), m.end()) for m in _HEX_HASH_RE.finditer(text)]

    def _in_hex(s: int, e: int) -> bool:
        return any(hs <= s and e <= he for hs, he in hex_spans)

    def _scan_run(match: re.Match[str]) -> str:
        run_s, run_e = match.start(), match.end()
        if _in_hex(run_s, run_e):
            return match.group(0)
        run = match.group(0)
        groups = [(gm.start(), gm.end(), gm.group(0)) for gm in re.finditer(r"\d+", run)]
        if len(groups) == 1:
            raw_digits = groups[0][2]
            n = len(raw_digits)
            if n < 13:
                return run
            if 13 <= n <= 19:
                return replacement if luhn_valid(raw_digits) else run
            # Contiguous digit stream > 19 digits: slide 19..13-digit Luhn window
            out_parts: list[str] = []
            idx = 0
            while idx < n:
                matched_len = 0
                if n - idx >= 13:
                    for w in range(min(19, n - idx), 12, -1):
                        if luhn_valid(raw_digits[idx : idx + w]):
                            matched_len = w
                            break
                if matched_len:
                    out_parts.append(replacement)
                    idx += matched_len
                else:
                    out_parts.append(raw_digits[idx])
                    idx += 1
            return "".join(out_parts)

        # Multi-group run separated by spaces/hyphens: slide across group boundaries for 13..19 digits
        g_count = len(groups)
        rebuilt: list[str] = []
        cursor = 0
        gi = 0
        while gi < g_count:
            best_gj = -1
            digit_acc = ""
            for gj in range(gi, g_count):
                digit_acc += groups[gj][2]
                if len(digit_acc) > 19:
                    break
                if 13 <= len(digit_acc) <= 19 and luhn_valid(digit_acc):
                    best_gj = gj
            if best_gj >= 0:
                rebuilt.append(run[cursor : groups[gi][0]])
                rebuilt.append(replacement)
                cursor = groups[best_gj][1]
                gi = best_gj + 1
            else:
                gi += 1
        rebuilt.append(run[cursor:])
        return "".join(rebuilt)

    return _DIGIT_GROUP_RUN_RE.sub(_scan_run, text)


def compute_shannon_entropy(token: str) -> float:
    """Compute Shannon entropy in bits per character over a candidate credential token."""
    if not token:
        return 0.0
    length = len(token)
    counts = Counter(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_high_entropy_secret(token: str) -> bool:
    """Determine whether a candidate string exhibits high Shannon entropy indicative of credentials."""
    if len(token) < 18:
        return False
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    classes = int(has_upper) + int(has_lower) + int(has_digit) + int(any(c in "_-+=" for c in token))
    if classes < 3:
        return False
    return compute_shannon_entropy(token) >= 3.85


def scrub_pii_string(value: str) -> tuple[str, int]:
    """Scrub SSN, sliding 13..19-digit Luhn cards, email, phone, and known live secret prefixes."""
    cleaned = SSN_RE.sub("[REDACTED_SSN]", value)
    cleaned = redact_luhn_windows(cleaned, "[REDACTED_PAYMENT_CARD]")
    cleaned = EMAIL_RE.sub("[REDACTED_EMAIL]", cleaned)
    cleaned = PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    for _, sec_re in SECRET_SCAN_REGEXES:
        cleaned = sec_re.sub("[REDACTED_SECRET]", cleaned)
    count = 1 if cleaned != value else 0
    return cleaned, count
