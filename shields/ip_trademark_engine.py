"""
Nomos-42 Phase 6 Pillar 4: Phonetic IPA, Soundex/Metaphone/MRA, Homoglyph & Brand Clearance Engine.

Facade re-exporting phonetics and brand clearance engine primitives (F10, F13, F20).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Sequence

from shields.brand_clearance import (
    CONFUSABLE_CHAR_MAP,
    DEFAULT_PROTECTED_AI_MARKS,
    TrademarkClearanceContract,
    detect_confusable_homoglyphs,
    evaluate_brand_trademark_clearance,
    evaluate_brand_trademark_clearance_typed,
    extract_brand_surfaces,
)
from shields.phonetics import (
    american_soundex,
    damerau_levenshtein_distance,
    ipa_phonetic_feature_distance,
    jaro_winkler_similarity,
    metaphone_code,
    uspto_mra_codex,
    uspto_mra_compare,
    word_to_ipa_phones,
)

inferred_anger_or_yelling: bool = False

__all__ = [
    "CONFUSABLE_CHAR_MAP",
    "DEFAULT_PROTECTED_AI_MARKS",
    "TrademarkClearanceContract",
    "american_soundex",
    "cli_check_trademark",
    "damerau_levenshtein_distance",
    "detect_confusable_homoglyphs",
    "evaluate_brand_trademark_clearance",
    "evaluate_brand_trademark_clearance_typed",
    "extract_brand_surfaces",
    "inferred_anger_or_yelling",
    "ipa_phonetic_feature_distance",
    "jaro_winkler_similarity",
    "metaphone_code",
    "uspto_mra_codex",
    "uspto_mra_compare",
    "word_to_ipa_phones",
]


def cli_check_trademark(candidate_name: str) -> int:
    """CLI entrypoint for `./nomos trademark <candidate_name>`."""
    import sys

    rep = evaluate_brand_trademark_clearance({"package.json": json.dumps({"name": candidate_name})})
    sys.stdout.write(json.dumps(rep, indent=2, sort_keys=True) + "\n")
    return 0 if rep["cleared"] else 2
