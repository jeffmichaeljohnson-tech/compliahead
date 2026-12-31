"""Recursive-descent SPDX 2.x/3.x boolean AST parser & closed-world 5-state license classifier.

Conformity: NOT CLAIMED. Deterministic technical inventory only; not legal advice.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any

inferred_anger_or_yelling: bool = False

CONFORMITY_NOT_CLAIMED = "Conformity: NOT CLAIMED"
PERMISSIVE_ATTRIBUTION = "PERMISSIVE_ATTRIBUTION"
WEAK_COPYLEFT_REVIEW = "WEAK_COPYLEFT_REVIEW"
RESTRICTED_BLOCKED = "RESTRICTED_BLOCKED"
UNLICENSED_OR_CUSTOM_HOLD = "UNLICENSED_OR_CUSTOM_HOLD"
AMBIGUOUS_NEEDS_COUNSEL = "AMBIGUOUS_NEEDS_COUNSEL"

_STATE_RANK = {
    PERMISSIVE_ATTRIBUTION: 0,
    WEAK_COPYLEFT_REVIEW: 1,
    UNLICENSED_OR_CUSTOM_HOLD: 2,
    AMBIGUOUS_NEEDS_COUNSEL: 3,
    RESTRICTED_BLOCKED: 4,
}
_PERMISSIVE = frozenset({
    "mit", "mit-0", "apache-2.0", "bsd-2-clause", "bsd-3-clause", "isc",
    "cc0-1.0", "unlicense", "wtfpl", "cc-by-4.0", "cc-by-3.0", "zlib", "0bsd", "bsl-1.0",
})
_WEAK_COPYLEFT = frozenset({
    "mpl-2.0", "lgpl-2.1", "lgpl-2.1-only", "lgpl-2.1-or-later",
    "lgpl-3.0", "lgpl-3.0-only", "lgpl-3.0-or-later", "epl-2.0", "cddl-1.0", "bsd-4-clause",
})
_RESTRICTED = frozenset({
    "gpl-2.0", "gpl-2.0-only", "gpl-2.0-or-later", "gpl-3.0", "gpl-3.0-only", "gpl-3.0-or-later",
    "agpl-3.0", "agpl-3.0-only", "agpl-3.0-or-later", "sspl-1.0", "busl-1.1", "elastic-2.0",
    "polyform-noncommercial-1.0.0", "polyform-small-business-1.0.0", "commons-clause",
    "fsl-1.1-mit", "fsl-1.1-apache-2.0", "cc-by-nc", "cc-by-nc-3.0", "cc-by-nc-4.0",
    "cc-by-nc-sa-3.0", "cc-by-nc-sa-4.0", "cc-by-sa-3.0", "cc-by-sa-4.0",
})
_ALLOWED_EXCEPTIONS = frozenset({
    ("gpl-2.0-only", "classpath-exception-2.0"), ("gpl-2.0-or-later", "classpath-exception-2.0"),
    ("gpl-2.0", "classpath-exception-2.0"), ("apache-2.0", "llvm-exception"),
})
_UNLICENSED_TOKENS = frozenset({"unlicensed", "proprietary", "none", "all rights reserved"})
_CUSTOM_PREFIXES = ("openrail", "llama", "meta-llama", "gemma", "creativeml-openrail", "bfl-nc")
_TOKEN_RE = re.compile(r"\(|\)|[A-Za-z0-9][A-Za-z0-9.\-+]*")
_BOILERPLATE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("AGPL-3.0-only", ("gnu affero general public license", "version 3")),
    ("LGPL-3.0-only", ("gnu lesser general public license", "version 3")),
    ("LGPL-2.1-only", ("gnu lesser general public license", "version 2.1")),
    ("GPL-3.0-only", ("gnu general public license", "version 3")),
    ("GPL-2.0-only", ("gnu general public license", "version 2")),
    ("SSPL-1.0", ("server side public license", "version 1")),
    ("CC-BY-NC-4.0", ("creative commons", "noncommercial", "4.0")),
    ("CC-BY-SA-4.0", ("creative commons", "sharealike", "4.0")),
    ("MPL-2.0", ("mozilla public license", "version 2.0")),
    ("BSD-4-Clause", ("redistribution and use in source and binary forms", "all advertising materials mentioning features")),
    ("Apache-2.0", ("apache license", "version 2.0, january 2004", "terms and conditions for use, reproduction, and distribution")),
    ("MIT", ("permission is hereby granted, free of charge, to any person obtaining a copy", "without restriction, including without limitation the rights")),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name of")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms", "redistributions of source code must retain the above copyright")),
    ("ISC", ("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee",)),
    ("CC-BY-4.0", ("creative commons", "attribution 4.0")),
    ("CC0-1.0", ("cc0 1.0 universal", "public domain dedication")),
    ("Unlicense", ("this is free and unencumbered software released into the public domain",)),
)


def _norm_id(raw: str) -> str:
    return re.sub(r"\+$", "", raw.strip().lower())


def _check_ascii_spdx(expr: str) -> str | None:
    if not expr or not expr.strip():
        return "EMPTY_LICENSE"
    if unicodedata.normalize("NFKC", expr) != expr or not expr.isascii():
        return "UNVERIFIED_LICENSE_HOMOGLYPH"
    if any(ord(c) < 32 or ord(c) == 127 for c in expr):
        return "UNVERIFIED_LICENSE_HOMOGLYPH"
    return None


def parse_spdx_expression(expr: str) -> tuple[str, ...]:
    """Parse an SPDX expression into a nested tuple AST using recursive descent."""
    tokens = _TOKEN_RE.findall(expr)
    joined = "".join(tokens)
    compact = re.sub(r"\s+", "", expr)
    if not tokens or joined != compact:
        raise ValueError("SPDX_SYNTAX_ERROR")
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or() -> Any:
        left = parse_and()
        while (t := peek()) is not None and t.upper() == "OR":
            consume()
            left = ("OR", left, parse_and())
        return left

    def parse_and() -> Any:
        left = parse_with()
        while (t := peek()) is not None and t.upper() == "AND":
            consume()
            left = ("AND", left, parse_with())
        return left

    def parse_with() -> Any:
        left = parse_primary()
        if (t := peek()) is not None and t.upper() == "WITH":
            consume()
            exc = peek()
            if exc is None or exc in ("(", ")") or exc.upper() in ("OR", "AND", "WITH"):
                raise ValueError("SPDX_WITH_EXCEPTION_MISSING")
            return ("WITH", left, consume())
        return left

    def parse_primary() -> Any:
        tok = peek()
        if tok is None or tok == ")" or tok.upper() in ("OR", "AND", "WITH"):
            raise ValueError("SPDX_UNEXPECTED_TOKEN")
        if tok == "(":
            consume()
            inner = parse_or()
            if peek() != ")":
                raise ValueError("SPDX_UNCLOSED_PAREN")
            consume()
            return inner
        return ("LIC", consume())

    ast = parse_or()
    if pos != len(tokens):
        raise ValueError("SPDX_TRAILING_TOKEN")
    return ast


def _eval_leaf(lic_raw: str, exc_raw: str | None, *, commercial: bool) -> dict[str, Any]:
    lid = _norm_id(lic_raw)
    if exc_raw is not None:
        eid = exc_raw.strip().lower()
        if (lid, eid) in _ALLOWED_EXCEPTIONS:
            return {"state": WEAK_COPYLEFT_REVIEW, "elected": f"{lic_raw} WITH {exc_raw}", "licenses": [f"{lic_raw} WITH {exc_raw}"], "review": True, "reason": "SPDX_WITH_EXCEPTION_REVIEW"}
        return {"state": RESTRICTED_BLOCKED if lid in _RESTRICTED else AMBIGUOUS_NEEDS_COUNSEL, "elected": f"{lic_raw} WITH {exc_raw}", "licenses": [f"{lic_raw} WITH {exc_raw}"], "review": True, "reason": "SPDX_WITH_EXCEPTION_UNRECOGNIZED"}
    if lid in _PERMISSIVE:
        return {"state": PERMISSIVE_ATTRIBUTION, "elected": lic_raw, "licenses": [lic_raw], "review": lid == "cc-by-4.0", "reason": "PERMISSIVE"}
    if lid in _WEAK_COPYLEFT:
        return {"state": WEAK_COPYLEFT_REVIEW, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "WEAK_COPYLEFT_SOURCE_OBLIGATION"}
    if lid in _RESTRICTED:
        st = RESTRICTED_BLOCKED if commercial else WEAK_COPYLEFT_REVIEW
        return {"state": st, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "RESTRICTED_LICENSE"}
    if lid in _UNLICENSED_TOKENS or any(lid.startswith(p) for p in _CUSTOM_PREFIXES):
        return {"state": UNLICENSED_OR_CUSTOM_HOLD, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "UNLICENSED_OR_CUSTOM_TERMS"}
    return {"state": AMBIGUOUS_NEEDS_COUNSEL, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "UNKNOWN_SPDX_ID"}


def _eval_node(node: Any, *, commercial: bool) -> dict[str, Any]:
    op = node[0]
    if op == "LIC":
        return _eval_leaf(node[1], None, commercial=commercial)
    if op == "WITH":
        return _eval_leaf(node[1][1] if isinstance(node[1], tuple) and node[1][0] == "LIC" else str(node[1]), node[2], commercial=commercial)
    left = _eval_node(node[1], commercial=commercial)
    right = _eval_node(node[2], commercial=commercial)
    if op == "OR":
        lk = (_STATE_RANK[left["state"]], bool(left["review"]))
        rk = (_STATE_RANK[right["state"]], bool(right["review"]))
        chosen, other = (left, right) if lk <= rk else (right, left)
        dual = left["state"] != other["state"] or chosen["licenses"] != other["licenses"]
        return {"state": chosen["state"], "elected": chosen["elected"], "licenses": list(chosen["licenses"]), "review": chosen["review"], "reason": chosen["reason"], "dual_election_suggested": dual}
    worst = left if _STATE_RANK[left["state"]] >= _STATE_RANK[right["state"]] else right
    combined = list(dict.fromkeys([*left["licenses"], *right["licenses"]]))
    return {"state": worst["state"], "elected": " AND ".join(combined), "licenses": combined, "review": left["review"] or right["review"], "reason": worst["reason"], "dual_election_suggested": False}


def evaluate_spdx_expression(expr: str | None, *, commercial: bool = True) -> dict[str, Any]:
    """Evaluate any SPDX expression string into the closed-world 5-state classification."""
    if not isinstance(expr, str) or not expr.strip():
        return {"expression": "", "state": UNLICENSED_OR_CUSTOM_HOLD, "allowed": False, "elected_license": "", "licenses": [], "review_required": True, "dual_election_suggested": False, "reason": "MISSING_LICENSE", "conformity": CONFORMITY_NOT_CLAIMED}
    raw = expr.strip()
    low = raw.lower()
    if low in _UNLICENSED_TOKENS or low.startswith("see license in ") or "all rights reserved" in low:
        return {"expression": raw, "state": UNLICENSED_OR_CUSTOM_HOLD, "allowed": False, "elected_license": "", "licenses": [raw], "review_required": True, "dual_election_suggested": False, "reason": "UNLICENSED_OR_PROPRIETARY", "conformity": CONFORMITY_NOT_CLAIMED}
    if (bad := _check_ascii_spdx(raw)) is not None:
        return {"expression": raw, "state": AMBIGUOUS_NEEDS_COUNSEL, "allowed": False, "elected_license": "", "licenses": [], "review_required": True, "dual_election_suggested": False, "reason": bad, "conformity": CONFORMITY_NOT_CLAIMED}
    try:
        ast = parse_spdx_expression(raw)
    except ValueError as exc:
        return {"expression": raw, "state": AMBIGUOUS_NEEDS_COUNSEL, "allowed": False, "elected_license": "", "licenses": [], "review_required": True, "dual_election_suggested": False, "reason": str(exc), "conformity": CONFORMITY_NOT_CLAIMED}
    res = _eval_node(ast, commercial=commercial)
    allowed = res["state"] in (PERMISSIVE_ATTRIBUTION, WEAK_COPYLEFT_REVIEW)
    return {
        "expression": raw, "state": res["state"], "allowed": allowed,
        "elected_license": res["elected"], "licenses": res["licenses"],
        "review_required": bool(res["review"]), "dual_election_suggested": bool(res.get("dual_election_suggested", False)),
        "reason": res["reason"], "conformity": CONFORMITY_NOT_CLAIMED,
    }


def identify_license_text(text: str) -> str:
    """Identify canonical SPDX ID from license boilerplate text without false substring matches."""
    if not isinstance(text, str) or not text.strip():
        return ""
    stripped = "".join(c for c in unicodedata.normalize("NFKC", text) if unicodedata.category(c) != "Cf")
    norm = re.sub(r"\s+", " ", stripped).strip().lower()
    for spdx_id, phrases in _BOILERPLATE_RULES:
        if all(p in norm for p in phrases):
            return spdx_id
    return ""


__all__ = [
    "AMBIGUOUS_NEEDS_COUNSEL", "CONFORMITY_NOT_CLAIMED", "PERMISSIVE_ATTRIBUTION", "RESTRICTED_BLOCKED",
    "UNLICENSED_OR_CUSTOM_HOLD", "WEAK_COPYLEFT_REVIEW", "evaluate_spdx_expression",
    "identify_license_text", "parse_spdx_expression",
]
