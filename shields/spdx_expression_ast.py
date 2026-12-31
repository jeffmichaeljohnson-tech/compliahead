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
MAX_SPDX_EXPR_LEN = 2048
MAX_PAREN_DEPTH = 32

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
_DOCREF_RE = re.compile(r"\ADocumentRef-[A-Za-z0-9.-]+:(?:LicenseRef|AdditionRef)-[A-Za-z0-9.-]+\Z")
_TOKEN_RE = re.compile(r"\(|\)|DocumentRef-[A-Za-z0-9.-]+:(?:LicenseRef|AdditionRef)-[A-Za-z0-9.-]+|[A-Za-z0-9][A-Za-z0-9.\-+]*")
_INVISIBLE_EXTRA = frozenset({"\u034f", "\u3164", *(chr(cp) for cp in range(0xFE00, 0xFE10))})
_COMMENT_PREFIX_RE = re.compile(r"^[ \t]*(?://|#|\*(?!/))[ \t]?", re.MULTILINE)
_GPL_IDS = frozenset({"AGPL-3.0", "LGPL-3.0", "LGPL-2.1", "GPL-3.0", "GPL-2.0"})
_BOILERPLATE_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("AGPL-3.0", ("gnu affero general public license", "version 3")),
    ("LGPL-3.0", ("gnu lesser general public license", "version 3")),
    ("LGPL-2.1", ("gnu lesser general public license", "version 2.1")),
    ("GPL-3.0", ("gnu general public license", "version 3")),
    ("GPL-2.0", ("gnu general public license", "version 2")),
    ("SSPL-1.0", ("server side public license", "version 1")),
    ("BUSL-1.1", ("business source license 1.1",)),
    ("Elastic-2.0", ("elastic license 2.0",)),
    ("EPL-2.0", ("eclipse public license", "version 2.0")),
    ("CDDL-1.0", ("common development and distribution license", "version 1.0")),
    ("CC-BY-NC-SA-4.0", ("creative commons", "noncommercial", "sharealike", "4.0")),
    ("CC-BY-NC-4.0", ("creative commons", "noncommercial", "4.0")),
    ("CC-BY-SA-4.0", ("creative commons", "sharealike", "4.0")),
    ("MPL-2.0", ("mozilla public license", "version 2.0")),
    ("BSD-4-Clause", ("redistribution and use in source and binary forms", "all advertising materials mentioning features")),
    ("Apache-2.0", ("apache license", "version 2.0, january 2004", "terms and conditions for use, reproduction, and distribution")),
    ("MIT-0", ("mit no attribution", "permission is hereby granted, free of charge")),
    ("0BSD", ("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted", "copyright notice and this permission notice")),
    ("MIT", ("permission is hereby granted, free of charge, to any person obtaining a copy", "without restriction, including without limitation the rights")),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name")),
    ("BSD-2-Clause", ("redistribution and use in source and binary forms", "redistributions of source code must retain the above copyright")),
    ("ISC", ("permission to use, copy, modify, and/or distribute this software for any purpose with or without fee",)),
    ("Zlib", ("provided 'as-is', without any express or implied warranty", "origin of this software must not be misrepresented")),
    ("BSL-1.0", ("boost software license - version 1.0",)),
    ("CC-BY-4.0", ("creative commons", "attribution 4.0")),
    ("CC0-1.0", ("cc0 1.0 universal", "public domain dedication")),
    ("Unlicense", ("this is free and unencumbered software released into the public domain",)),
)


def spdx_base_family(raw: str) -> str:
    """Normalize an SPDX ID to lowercase base family (stripping -only/-or-later/+)."""
    return re.sub(r"(?:-(?:only|or-later)|\+)$", "", str(raw or "").strip().casefold())


def _norm_id(raw: str) -> str:
    return re.sub(r"\+$", "", raw.strip().casefold())


def _check_ascii_spdx(expr: str) -> str | None:
    if not expr or not expr.strip():
        return "EMPTY_LICENSE"
    if len(expr) > MAX_SPDX_EXPR_LEN:
        return "SPDX_EXPRESSION_TOO_LONG"
    if unicodedata.normalize("NFKC", expr) != expr or not expr.isascii():
        return "UNVERIFIED_LICENSE_HOMOGLYPH"
    if any(ord(c) < 32 or ord(c) == 127 for c in expr):
        return "UNVERIFIED_LICENSE_HOMOGLYPH"
    return None


def _validate_simple_token(tok: str) -> None:
    if _DOCREF_RE.fullmatch(tok):
        return
    if "+" in tok:
        if tok.lower().startswith(("licenseref-", "documentref-")) or tok.count("+") > 1 or not tok.endswith("+"):
            raise ValueError("SPDX_SYNTAX_ERROR")


def _hold_result(expr: str, state: str, reason: str, licenses: list[str] | None = None) -> dict[str, Any]:
    return {"expression": expr, "state": state, "allowed": False, "elected_license": "", "licenses": list(licenses or []),
            "review_required": True, "dual_election_suggested": False, "reason": reason, "conformity": CONFORMITY_NOT_CLAIMED}


def parse_spdx_expression(expr: str) -> tuple[str, ...]:
    """Parse an SPDX expression into a nested tuple AST using bounded recursive descent."""
    if len(expr) > MAX_SPDX_EXPR_LEN:
        raise ValueError("SPDX_EXPRESSION_TOO_LONG")
    tokens = _TOKEN_RE.findall(expr)
    if not tokens or "".join(tokens) != re.sub(r"\s+", "", expr):
        raise ValueError("SPDX_SYNTAX_ERROR")
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def parse_or(depth: int) -> Any:
        left = parse_and(depth)
        while (t := peek()) is not None and t.upper() == "OR":
            consume()
            left = ("OR", left, parse_and(depth))
        return left

    def parse_and(depth: int) -> Any:
        left = parse_with(depth)
        while (t := peek()) is not None and t.upper() == "AND":
            consume()
            left = ("AND", left, parse_with(depth))
        return left

    def parse_with(depth: int) -> Any:
        left = parse_primary(depth)
        if (t := peek()) is not None and t.upper() == "WITH":
            if not (isinstance(left, tuple) and left[0] == "LIC"):
                raise ValueError("SPDX_SYNTAX_ERROR")
            consume()
            exc = peek()
            if exc is None or exc in ("(", ")") or exc.upper() in ("OR", "AND", "WITH"):
                raise ValueError("SPDX_WITH_EXCEPTION_MISSING")
            exc_tok = consume()
            _validate_simple_token(exc_tok)
            if "+" in exc_tok:
                raise ValueError("SPDX_SYNTAX_ERROR")
            return ("WITH", left, exc_tok)
        return left

    def parse_primary(depth: int) -> Any:
        tok = peek()
        if tok is None or tok == ")" or tok.upper() in ("OR", "AND", "WITH"):
            raise ValueError("SPDX_UNEXPECTED_TOKEN")
        if tok == "(":
            if depth + 1 > MAX_PAREN_DEPTH:
                raise ValueError("SPDX_MAX_DEPTH_EXCEEDED")
            consume()
            inner = parse_or(depth + 1)
            if peek() != ")":
                raise ValueError("SPDX_UNCLOSED_PAREN")
            consume()
            return inner
        lic_tok = consume()
        _validate_simple_token(lic_tok)
        return ("LIC", lic_tok)

    ast = parse_or(0)
    if pos != len(tokens):
        raise ValueError("SPDX_TRAILING_TOKEN")
    return ast


def _eval_leaf(lic_raw: str, exc_raw: str | None, *, commercial: bool) -> dict[str, Any]:
    lid = _norm_id(lic_raw)
    if exc_raw is not None:
        eid = exc_raw.strip().casefold()
        if (lid, eid) in _ALLOWED_EXCEPTIONS:
            return {"state": WEAK_COPYLEFT_REVIEW, "elected": f"{lic_raw} WITH {exc_raw}", "licenses": [f"{lic_raw} WITH {exc_raw}"], "review": True, "reason": "SPDX_WITH_EXCEPTION_REVIEW"}
        return {"state": RESTRICTED_BLOCKED if lid in _RESTRICTED else AMBIGUOUS_NEEDS_COUNSEL, "elected": f"{lic_raw} WITH {exc_raw}", "licenses": [f"{lic_raw} WITH {exc_raw}"], "review": True, "reason": "SPDX_WITH_EXCEPTION_UNRECOGNIZED"}
    if lid in _PERMISSIVE:
        return {"state": PERMISSIVE_ATTRIBUTION, "elected": lic_raw, "licenses": [lic_raw], "review": lid in ("cc-by-3.0", "cc-by-4.0"), "reason": "PERMISSIVE"}
    if lid in _WEAK_COPYLEFT:
        return {"state": WEAK_COPYLEFT_REVIEW, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "WEAK_COPYLEFT_SOURCE_OBLIGATION"}
    if lid in _RESTRICTED:
        return {"state": RESTRICTED_BLOCKED if commercial else WEAK_COPYLEFT_REVIEW, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "RESTRICTED_LICENSE"}
    if lid in _UNLICENSED_TOKENS or any(lid.startswith(p) for p in _CUSTOM_PREFIXES):
        return {"state": UNLICENSED_OR_CUSTOM_HOLD, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "UNLICENSED_OR_CUSTOM_TERMS"}
    return {"state": AMBIGUOUS_NEEDS_COUNSEL, "elected": lic_raw, "licenses": [lic_raw], "review": True, "reason": "UNKNOWN_SPDX_ID"}


def _eval_node(node: Any, *, commercial: bool) -> dict[str, Any]:
    op = node[0]
    if op == "LIC":
        return _eval_leaf(node[1], None, commercial=commercial)
    if op == "WITH":
        return _eval_leaf(node[1][1], node[2], commercial=commercial)
    left = _eval_node(node[1], commercial=commercial)
    right = _eval_node(node[2], commercial=commercial)
    if op == "OR":
        lk = (_STATE_RANK[left["state"]], bool(left["review"]))
        rk = (_STATE_RANK[right["state"]], bool(right["review"]))
        chosen, other = (left, right) if lk <= rk else (right, left)
        dual = chosen["state"] != other["state"] or chosen["licenses"] != other["licenses"]
        return {"state": chosen["state"], "elected": chosen["elected"], "licenses": list(chosen["licenses"]), "review": chosen["review"], "reason": chosen["reason"], "dual_election_suggested": dual}
    worst = left if _STATE_RANK[left["state"]] >= _STATE_RANK[right["state"]] else right
    combined = list(dict.fromkeys([*left["licenses"], *right["licenses"]]))
    return {"state": worst["state"], "elected": " AND ".join(combined), "licenses": combined, "review": left["review"] or right["review"], "reason": worst["reason"], "dual_election_suggested": False}


def evaluate_spdx_expression(expr: str | None, *, commercial: bool = True) -> dict[str, Any]:
    """Evaluate any SPDX expression string into the closed-world 5-state classification."""
    if not isinstance(expr, str) or not expr.strip():
        return _hold_result("", UNLICENSED_OR_CUSTOM_HOLD, "MISSING_LICENSE")
    raw = expr.strip()
    low = raw.casefold()
    if low in _UNLICENSED_TOKENS or low.startswith("see license in ") or "all rights reserved" in low:
        return _hold_result(raw, UNLICENSED_OR_CUSTOM_HOLD, "UNLICENSED_OR_PROPRIETARY", [raw])
    if (bad := _check_ascii_spdx(raw)) is not None:
        return _hold_result(raw, AMBIGUOUS_NEEDS_COUNSEL, bad)
    try:
        ast = parse_spdx_expression(raw)
    except (ValueError, RecursionError) as exc:
        reason = "SPDX_MAX_DEPTH_EXCEEDED" if isinstance(exc, RecursionError) else str(exc)
        return _hold_result(raw, AMBIGUOUS_NEEDS_COUNSEL, reason)
    res = _eval_node(ast, commercial=commercial)
    return {"expression": raw, "state": res["state"], "allowed": res["state"] in (PERMISSIVE_ATTRIBUTION, WEAK_COPYLEFT_REVIEW),
            "elected_license": res["elected"], "licenses": res["licenses"], "review_required": bool(res["review"]),
            "dual_election_suggested": bool(res.get("dual_election_suggested", False)), "reason": res["reason"], "conformity": CONFORMITY_NOT_CLAIMED}


def _normalize_license_text(text: str) -> str:
    decomment = _COMMENT_PREFIX_RE.sub("", text)
    cleaned = "".join(c for c in unicodedata.normalize("NFKC", decomment) if unicodedata.category(c) != "Cf" and c not in _INVISIBLE_EXTRA)
    return re.sub(r"\s+", " ", cleaned).strip().casefold()


def identify_license_text(text: str) -> str:
    """Identify canonical SPDX ID from license boilerplate without cross-reference false positives."""
    if not isinstance(text, str) or not text.strip():
        return ""
    norm = _normalize_license_text(text)
    header = norm[:600]
    if "mozilla public license" in header and "version 2.0" in header:
        return "MPL-2.0"
    sec_idx = norm.find('"secondary licenses" means')
    gpl_scope = norm[:sec_idx] if sec_idx > 0 else norm
    for spdx_id, phrases in _BOILERPLATE_RULES:
        haystack = gpl_scope if spdx_id in _GPL_IDS else norm
        if all(p in haystack for p in phrases):
            if spdx_id in _GPL_IDS:
                return f"{spdx_id}-or-later" if "any later version" in haystack else f"{spdx_id}-only"
            return spdx_id
    return ""


def spdx_declared_families(expr: str) -> set[str]:
    """Return lowercase base families of every license referenced in an SPDX AST."""
    try:
        stack: list[Any] = [parse_spdx_expression(expr.strip())]
    except (ValueError, RecursionError):
        return set()
    out: set[str] = set()
    while stack:
        node = stack.pop()
        if node[0] in ("LIC", "WITH"):
            out.add(spdx_base_family(node[1] if node[0] == "LIC" else node[1][1]))
        else:
            stack.extend((node[1], node[2]))
    return out


__all__ = [
    "AMBIGUOUS_NEEDS_COUNSEL", "CONFORMITY_NOT_CLAIMED", "MAX_PAREN_DEPTH", "MAX_SPDX_EXPR_LEN",
    "PERMISSIVE_ATTRIBUTION", "RESTRICTED_BLOCKED", "UNLICENSED_OR_CUSTOM_HOLD", "WEAK_COPYLEFT_REVIEW",
    "evaluate_spdx_expression", "identify_license_text", "parse_spdx_expression",
    "spdx_base_family", "spdx_declared_families",
]
