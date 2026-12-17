#!/opt/homebrew/bin/python3 -I
"""
Nomos-42 Genesis Completeness Verifier (`readiness/verify_genesis.py`).
Mechanistically verifies that `governance/REQUIREMENTS_LOCK.json` contains 100% of:
- All 22 Compliance Surfaces (`S1`..`S19`, `S20.A`, `S20.B`, `S20.C`)
- All 10 Governance Paradoxes (`P1`..`P10`)
- All 24 Open-Source Olympics Weight Classes (`WC-01`..`WC-24`)
- All 10 Dual-Mode Open-Source Adapters
- All 75 Falsification Vectors (`F0`..`F74`)
- All 24 Cross-Vendor Audit Findings (`CLAUDE-AUD-01`..`CLAUDE-AUD-24`)
- All 4 Mandatory Product Pillars & Phases (`Stage_1_3`, `Phase_3_5`, `Phase_4`..`Phase_8`, `Phase_10`..`Phase_15`, `Phase_21`, `Phase_24`..`Phase_31`)
- At least `MIN_ATOMIC_REQUIREMENTS` (55) atomic requirements
- Non-empty regular-file presence (0 symlinks, 0 hardlinks) of the v1 Wave-2 surfaces: one `tests/test_v1_lane{1,2,3,4}_*.py` suite per lane,
  `standards/acceptance_oracles/v1_oracles.py` and the Stage-2 offline auditor verifier page
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

while sys.path and sys.path[0] in ("", "."):
    sys.path.pop(0)

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXPECTED_SURFACES: frozenset[str] = frozenset(
    [f"S{i}" for i in range(1, 20)] + ["S20.A", "S20.B", "S20.C"]
)
EXPECTED_PARADOXES: frozenset[str] = frozenset(f"P{i}" for i in range(1, 11))
EXPECTED_WEIGHT_CLASSES: frozenset[str] = frozenset(f"WC-{i:02d}" for i in range(1, 25))
EXPECTED_FALSIFICATIONS: frozenset[str] = frozenset(f"F{i}" for i in range(0, 75))
EXPECTED_AUDIT_IDS: frozenset[str] = frozenset(f"CLAUDE-AUD-{i:02d}" for i in range(1, 25))
EXPECTED_PILLARS: frozenset[str] = frozenset({"Pillar_1", "Pillar_2", "Pillar_3", "Pillar_4", "Core_Foundation"})
EXPECTED_PHASES: frozenset[str] = frozenset(
    {
        "Stage_1_3",
        "Phase_3_5",
        "Phase_4",
        "Phase_5",
        "Phase_6",
        "Phase_7",
        "Phase_8",
        "Phase_10",
        "Phase_11",
        "Phase_12",
        "Phase_13",
        "Phase_14",
        "Phase_15",
        "Phase_21",
        *(f"Phase_{n}" for n in range(24, 32)),
    }
)
MIN_ATOMIC_REQUIREMENTS: int = 55
V1_LANE_TEST_GLOBS: tuple[str, ...] = tuple(f"test_v1_lane{n}_*.py" for n in range(1, 5))
V1_REQUIRED_REGULAR_FILES: tuple[str, ...] = (
    "standards/acceptance_oracles/v1_oracles.py",
    "apps/command_center/static/CompliAhead_Stage2_Offline_Auditor_Verifier.html",
)
ALLOWED_REQ_KEYS: frozenset[str] = frozenset(
    {"req_id", "pillar", "phase", "description", "required_files", "required_python_symbols", "test_module"}
)



def symlinked_component(ws: Path, rel: str) -> str | None:
    """First component of `rel` under `ws` (leaf included) that is a symlink, else None; catches symlinked parents."""
    cur = ws
    for part in Path(rel).parts:
        cur = cur / part
        if cur.is_symlink():
            return cur.relative_to(ws).as_posix()
    return None


def _is_plain_regular_file(ws: Path, rel: str) -> bool:
    """Non-empty regular file reached without any symlinked path component, with exactly one hard link."""
    fp = ws / rel
    if symlinked_component(ws, rel) or not fp.is_file():
        return False
    st = os.lstat(fp)
    return stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_size > 0


def _check_v1_surface_files(ws: Path, errors: list[str]) -> int:
    """Append an error for each missing/non-regular v1 surface; return how many surfaces were checked."""
    tests_dir = ws / "tests"
    for pattern in V1_LANE_TEST_GLOBS:
        hits = sorted(tests_dir.glob(pattern)) if tests_dir.is_dir() and not symlinked_component(ws, "tests") else []
        if not hits:
            errors.append(f"MISSING_V1_LANE_TEST_SUITE:tests/{pattern}")
        for fp in hits:
            if not _is_plain_regular_file(ws, f"tests/{fp.name}"):
                errors.append(f"EMPTY_OR_NON_REGULAR_V1_LANE_TEST_SUITE:tests/{fp.name}")
    for rel in V1_REQUIRED_REGULAR_FILES:
        if not _is_plain_regular_file(ws, rel):
            errors.append(f"MISSING_EMPTY_OR_NON_REGULAR_V1_FILE:{rel}")
    return len(V1_LANE_TEST_GLOBS) + len(V1_REQUIRED_REGULAR_FILES)


def verify_genesis_completeness(
    workspace_root: Path | None = None,
    *,
    check_files_exist: bool = True,
) -> dict[str, Any]:
    ws = Path(workspace_root or ROOT).resolve()
    lock_path = ws / "governance" / "REQUIREMENTS_LOCK.json"
    if lock_path.is_symlink():
        return {"genesis_complete": False, "errors": [f"SYMLINK_REQUIREMENTS_LOCK:{lock_path}"]}
    if not lock_path.is_file():
        return {"genesis_complete": False, "errors": [f"MISSING_REQUIREMENTS_LOCK:{lock_path}"]}

    try:
        lock_st = os.lstat(lock_path)
        if stat.S_ISLNK(lock_st.st_mode):
            return {"genesis_complete": False, "errors": [f"SYMLINK_REQUIREMENTS_LOCK:{lock_path}"]}
        if stat.S_ISREG(lock_st.st_mode) and lock_st.st_nlink > 1:
            return {"genesis_complete": False, "errors": [f"HARDLINK_REQUIREMENTS_LOCK:{lock_path}"]}
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"genesis_complete": False, "errors": ["INVALID_REQUIREMENTS_LOCK_ROOT"]}
    except (OSError, ValueError, TypeError) as exc:
        return {"genesis_complete": False, "errors": [f"CORRUPT_REQUIREMENTS_LOCK:{type(exc).__name__}:{exc}"]}
    errors: list[str] = []

    surfaces = set(data.get("surfaces_covered", []))
    if surfaces != EXPECTED_SURFACES:
        errors.append(f"MISSING_SURFACES:{sorted(EXPECTED_SURFACES - surfaces)}")

    paradoxes = set(data.get("paradoxes_covered", []))
    if paradoxes != EXPECTED_PARADOXES:
        errors.append(f"MISSING_PARADOXES:{sorted(EXPECTED_PARADOXES - paradoxes)}")

    wcs = set(data.get("weight_classes_covered", []))
    if wcs != EXPECTED_WEIGHT_CLASSES:
        errors.append(f"MISSING_WEIGHT_CLASSES:{sorted(EXPECTED_WEIGHT_CLASSES - wcs)}")

    adapters = list(data.get("dual_mode_adapters_covered", []))
    if len(set(adapters)) < 10:
        errors.append(f"MISSING_DUAL_MODE_ADAPTERS:found={len(set(adapters))}<10")

    falsifications = set(data.get("falsification_vectors_covered", []))
    if falsifications != EXPECTED_FALSIFICATIONS:
        errors.append(f"MISSING_FALSIFICATION_IDS:{sorted(EXPECTED_FALSIFICATIONS - falsifications)}")

    audits = set(data.get("audit_findings_covered", []))
    if audits != EXPECTED_AUDIT_IDS:
        errors.append(f"MISSING_AUDIT_IDS:{sorted(EXPECTED_AUDIT_IDS - audits)}")

    reqs = list(data.get("requirements", []))
    if len(reqs) < MIN_ATOMIC_REQUIREMENTS:
        errors.append(f"TOO_FEW_ATOMIC_REQUIREMENTS:{len(reqs)}<{MIN_ATOMIC_REQUIREMENTS}")

    seen_ids: set[str] = set()
    seen_pillars: set[str] = set()
    seen_phases: set[str] = set()
    for r in reqs:
        rid = str(r.get("req_id", ""))
        if not rid or rid in seen_ids:
            errors.append(f"DUPLICATE_OR_EMPTY_REQ_ID:{rid}")
        seen_ids.add(rid)
        unknown_keys = set(r.keys()) - ALLOWED_REQ_KEYS
        if unknown_keys:
            errors.append(f"UNKNOWN_REQ_KEYS:{rid}:{sorted(unknown_keys)}")
        if not list(r.get("required_python_symbols") or []):
            errors.append(f"EMPTY_REQUIRED_PYTHON_SYMBOLS:{rid}")
        seen_pillars.add(str(r.get("pillar", "")))
        seen_phases.add(str(r.get("phase", "")))
        req_files = list(r.get("required_files") or [])
        if not req_files:
            errors.append(f"EMPTY_REQUIRED_FILES:{rid}")
        test_mod = str(r.get("test_module") or "")
        if not test_mod:
            errors.append(f"EMPTY_TEST_MODULE:{rid}")
        if check_files_exist:
            for rel_f in [*req_files, *([test_mod] if test_mod else [])]:
                rel_p = Path(rel_f)
                if rel_p.is_absolute() or ".." in rel_p.parts:
                    errors.append(f"TRAVERSAL_LOCKED_FILE:{rid}:{rel_f}")
                    continue
                fp = ws / rel_p
                if not os.path.lexists(fp):
                    errors.append(f"MISSING_LOCKED_FILE:{rid}:{rel_f}")
                    continue
                fst = os.lstat(fp)
                if stat.S_ISLNK(fst.st_mode) or symlinked_component(ws, rel_f):
                    errors.append(f"SYMLINK_LOCKED_FILE:{rid}:{rel_f}")
                elif stat.S_ISREG(fst.st_mode) and fst.st_nlink > 1:
                    errors.append(f"HARDLINK_LOCKED_FILE:{rid}:{rel_f}")

    v1_checked = _check_v1_surface_files(ws, errors) if check_files_exist else 0
    if not EXPECTED_PILLARS.issubset(seen_pillars):
        errors.append(f"MISSING_PILLARS_IN_REQS:{sorted(EXPECTED_PILLARS - seen_pillars)}")
    if not EXPECTED_PHASES.issubset(seen_phases):
        errors.append(f"MISSING_PHASES_IN_REQS:{sorted(EXPECTED_PHASES - seen_phases)}")

    return {
        "genesis_complete": len(errors) == 0,
        "atomic_requirements_count": len(reqs),
        "surfaces_count": len(surfaces),
        "paradoxes_count": len(paradoxes),
        "weight_classes_count": len(wcs),
        "dual_mode_adapters_count": len(set(adapters)),
        "falsification_vectors_count": len(falsifications),
        "audit_findings_count": len(audits),
        "v1_surface_files_checked": v1_checked,
        "errors": errors,
    }


def main() -> int:
    os.umask(0o077)
    report = verify_genesis_completeness(ROOT)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["genesis_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
