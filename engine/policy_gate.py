"""
Nomos-42 Unified Constitutional, 8-Framework Charter & Topological 5-Engine Policy Gate.
Enforces CORE-VALUES-MASTER.md v2.0 (§6.1/6.2, §7/10 F57 Epistemic Gate, §11.1 #1 ZERO REMARKS,
§11.2 ALL CAPS neutrality & web3/wallet step-up, §14 Owner Cloud Exception), Monotonic Profile
Ratchet (RF-APP-14), and topological execution across the 5 <380-LOC domain engines.
"""

from __future__ import annotations

import contextlib
try:  # win32-safe transition lock (policy_gate_v23_win32_lock)
    import fcntl
except ImportError:  # win32
    fcntl = None  # type: ignore[assignment]
    import errno, msvcrt
import hashlib
import hmac
import importlib
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

from engine import (
    GateDecision,
    ScanContext,
    SurfaceFinding,
    WALLET_FEATURE_PATTERNS,
    WORKSPACE_ROOT,
)
from engine.domains import DOMAIN_PIPELINE_ORDER
from engine.integrity_ledger import PersistentWormLedgerFIM
from engine.ledger_verify import require_authority_signer, sign_with_authority

PROFILE_RANKS: dict[str, int] = {"shield": 0, "builder": 1, "enterprise": 2}
CONFORMITY_BANNERS: dict[str, str] = {
    "shield": "Conformity: NOT CLAIMED (Shield Security Mode — 100% Security/FIM/OWASP Floor Active)",
    "builder": "Conformity: BUILDER_READINESS (SBOM, Lineage & Provenance Active; External Audit Pending)",
    "enterprise": "Conformity: ENTERPRISE_AIMS_STAGE2_READY (38-Control ISO 42001 SoA & Cross-Vendor Audit Active)",
}
FLATTERY_PATTERNS: tuple[str, ...] = (
    "what a brilliant question",
    "you're an absolute genius",
    "great job!",
    "fantastic insight!",
)
VIOLENT_CODE_IDIOMS: dict[str, str] = {
    "master_slave": "primary_replica",
    "kill_switch": "circuit_breaker",
    "abort_child": "terminate_worker",
    "nuke_database": "reset_database",
}


class PolicyGate:
    """Deterministic constitutional & 8-framework policy orchestrator."""

    def __init__(self, workspace_root: Path | None = None, ledger: PersistentWormLedgerFIM | None = None) -> None:
        self.workspace_root = Path(workspace_root or WORKSPACE_ROOT).resolve()
        self.charter_path = self.workspace_root / "governance" / "AIMS_AND_GDPR_CHARTER.json"
        self.core_values_path = self.workspace_root / "governance" / "CORE-VALUES-MASTER.md"
        self.rules_path = self.workspace_root / "standards" / "domain_rules.json"
        self.ledger = ledger or PersistentWormLedgerFIM(self.workspace_root)

    def load_and_verify_charter(self) -> dict[str, Any]:
        if not self.charter_path.exists():
            raise FileNotFoundError(f"Missing Charter: {self.charter_path}")
        charter = json.loads(self.charter_path.read_text(encoding="utf-8"))
        soa = charter.get("iso_42001_aims", {}).get("soa_controls", {})
        if len(soa) != 38:
            raise ValueError(f"ISO 42001 Annex A requires 38 controls, found {len(soa)}")
        nist_counts = charter.get("nist_ai_rmf_and_omb", {}).get("subcategory_counts", {})
        if (nist_counts.get("GOVERN"), nist_counts.get("MAP"), nist_counts.get("MEASURE"), nist_counts.get("MANAGE"), nist_counts.get("TOTAL")) != (19, 18, 22, 13, 72):
            raise ValueError(f"NIST AI RMF 1.0 counts mismatch: {nist_counts}")
        if len(charter.get("imda_and_ai_verify", {}).get("ai_verify_11_pillars", [])) != 11:
            raise ValueError("IMDA AI Verify requires 11 pillars")
        if len(charter.get("lf_ai_and_data_foundation", {}).get("projects", [])) < 11:
            raise ValueError("LF AI & Data Foundation requires >=11 projects")
        expected_cv = charter.get("upstream_constitutional_bindings", {}).get("core_values_master_sha256", "")
        if expected_cv:
            if not self.core_values_path.exists():
                raise FileNotFoundError(f"Missing pinned CORE-VALUES-MASTER.md: {self.core_values_path}")
            actual_cv = hashlib.sha256(self.core_values_path.read_bytes()).hexdigest()
            if not hmac.compare_digest(expected_cv, actual_cv):
                raise PermissionError("CORE_VALUES_SHA256_DRIFT: CORE-VALUES-MASTER.md does not match Charter pin")
        child_cv_sha = str(charter.get("core_values_sha256", "")).strip()
        child_cv = self.workspace_root / "governance" / "CORE_VALUES.md"
        if child_cv_sha and child_cv.exists():
            if not hmac.compare_digest(child_cv_sha, hashlib.sha256(child_cv.read_bytes()).hexdigest()):
                raise PermissionError("CORE_VALUES_SHA256_DRIFT: CORE_VALUES.md does not match Charter pin")
        return charter

    def load_domain_rules(self) -> dict[str, Any]:
        if self.rules_path.exists():
            return json.loads(self.rules_path.read_text(encoding="utf-8"))
        return {}

    def get_active_profile(self) -> str:
        charter = self.load_and_verify_charter()
        prof = str(charter.get("active_governance_profile", "shield")).lower()
        return prof if prof in PROFILE_RANKS else "shield"

    @contextlib.contextmanager
    def _transition_lock(self):
        """Serialize profile transitions (read charter -> preflight -> write -> reseal) across processes."""
        fd = os.open(str(self.ledger.data_dir / "profile_transition.lock"), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            else:
                while True:  # LK_LOCK retries for ~10 s per call
                    try:
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                        break
                    except OSError as exc:  # EDEADLOCK/EACCES: still held; others propagate
                        if exc.errno not in (getattr(errno, "EDEADLOCK", errno.EDEADLK), errno.EACCES):
                            raise
            yield
        finally:
            try:
                if fcntl is None:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(fd)

    def _sealed_state(self) -> tuple[int, dict[str, tuple[Any, ...]]]:
        """(latest seq_no, its sealed FILE/DIR records reduced to content, mode and owner)."""
        with self.ledger._locked_db() as conn:
            row = conn.execute("SELECT seq_no, records_json FROM worm_fim_checkpoints ORDER BY seq_no DESC LIMIT 1;").fetchone()
        return (row[0], _reduced(json.loads(row[1]))) if row else (0, {})

    def _preflight_reseal(self, current: str, target: str, sealed: bool) -> dict[str, tuple[Any, ...]]:
        """CLAUDE-AUD-24: every check that can refuse a reseal runs before the charter is written. Besides the chain and
        sha256 checks of `verify_and_self_heal`, the live workspace must equal the last seal in content, mode, owner and
        file set, lease-permitted paths included, so a profile reseal never seals edits the approver did not see."""
        led = self.ledger
        require_authority_signer(led.authority_pub, led.authority_signer)
        if led.authority_pub is not None:
            probe = f"nomos42-profile-reseal-preflight|{current}->{target}|{time.time_ns()}".encode("utf-8")
            try:
                sign_with_authority(led.authority_pub, led.authority_signer, probe)
            except PermissionError:
                raise
            except Exception as exc:  # lazy external key absent/unreadable: fail closed before mutating
                raise PermissionError(f"NOMOS_AUTHORITY_SIGNER_UNAVAILABLE: {type(exc).__name__}") from exc
        drift = led.verify_and_self_heal(auto_restore=False, fast_path=False) if sealed else []
        live = _reduced(led._scan_workspace_records())
        if sealed and not drift:
            sealed_recs = self._sealed_state()[1]
            drift = sorted(k for k in sealed_recs.keys() | live.keys() if sealed_recs.get(k) != live.get(k))
        if drift:
            raise PermissionError(f"NOMOS_PROFILE_RESEAL_BLOCKED_BY_DRIFT: {drift[:5]}")
        return live

    def _write_charter_atomic(self, raw: bytes) -> None:
        st = os.lstat(self.charter_path)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"RED_FLAG_SYMLINK_IN_WORKSPACE: {self.charter_path.name} is not a regular file")
        self.ledger._atomic_restore_file(self.charter_path, raw, stat.S_IMODE(st.st_mode) or 0o644)

    def transition_profile(
        self, target_profile: str, actor_id: str = "CLI_USER", stepup_ticket_id: str = "", *,
        reseal_checkpoint: bool = False, cli_authorized: bool = False,
    ) -> str:
        """RF-APP-14 ratchet plus CLAUDE-AUD-24 reseal: on a sealed workspace the charter edit is sealed as
        `PROFILE_TRANSITION:{current}->{target}` so `verify_and_self_heal(auto_restore=True)` keeps it.
        `cli_authorized` records that the CLI ran `authorize_cli_governance_action`; it never bypasses a check."""
        target = target_profile.strip().lower()
        if target not in PROFILE_RANKS:
            raise ValueError(f"Unknown governance profile: {target_profile}")
        with self._transition_lock():
            return self._transition_locked(target, actor_id, stepup_ticket_id, reseal_checkpoint, cli_authorized)

    def _transition_locked(self, target: str, actor_id: str, stepup_ticket_id: str, reseal_checkpoint: bool, cli_authorized: bool) -> str:
        charter = self.load_and_verify_charter()
        current = str(charter.get("active_governance_profile", "shield")).lower()
        if target == current:  # no charter write, no reseal, no ticket
            return CONFORMITY_BANNERS[target]
        if PROFILE_RANKS[target] < PROFILE_RANKS.get(current, 0):
            diff_hash = hashlib.sha256(f"DOWNGRADE:{current}->{target}".encode("utf-8")).hexdigest()
            with self.ledger._locked_db() as conn:  # the approver typed a token for a `downgrade...` target, not for another action
                row = conn.execute("SELECT semantic_target FROM stepup_approval_spool WHERE ticket_id = ?;", (stepup_ticket_id,)).fetchone()
            if not stepup_ticket_id or not row or not str(row[0]).strip().casefold().startswith("downgrade") or not self.ledger.is_ticket_approved(stepup_ticket_id, diff_hash):
                raise PermissionError(
                    f"RF-APP-14_MONOTONIC_RATCHET_BLOCKED: Downgrade {current} -> {target} requires approved step-up ticket"
                )
        with self.ledger._locked_db() as conn:  # same test as stepup_review.has_existing_checkpoint_seal
            sealed = self.ledger.anchor_path.exists() or conn.execute("SELECT 1 FROM worm_fim_checkpoints LIMIT 1;").fetchone() is not None
        reseal = reseal_checkpoint or sealed
        live = self._preflight_reseal(current, target, sealed) if reseal else {}
        prior = self.charter_path.read_bytes()
        charter["active_governance_profile"] = target
        seq_before = self._sealed_state()[0] if reseal else 0
        try:
            self._write_charter_atomic(json.dumps(charter, indent=2, sort_keys=True).encode("utf-8") + (b"\n" if prior.endswith(b"\n") else b""))
            if reseal:
                self.ledger.create_checkpoint(event_type=f"PROFILE_TRANSITION:{current}->{target}")
        except BaseException:
            if not reseal or self._sealed_state()[0] == seq_before:  # once a checkpoint seals the new charter, restoring would contradict it
                self._write_charter_atomic(prior)
            raise
        rel_charter = "FILE:" + self.charter_path.relative_to(self.workspace_root).as_posix()
        seq_after, after = self._sealed_state() if reseal else (0, {})
        concurrent = sorted(k for k in after.keys() | live.keys() if k != rel_charter and after.get(k) != live.get(k)) if reseal else []
        ts_ns = time.time_ns()
        sig = hmac.new(self.ledger._hmac_key, f"{ts_ns}|{current}|{target}|{actor_id}".encode("utf-8"), hashlib.sha256).hexdigest()
        with self.ledger._locked_db() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                "INSERT INTO worm_policy_transitions (timestamp_ns, from_profile, to_profile, actor_id, transition_hmac) VALUES (?, ?, ?, ?, ?);",
                (ts_ns, current, target, actor_id, sig),
            )
            conn.execute("COMMIT;")
        self.ledger.append_audit_event(actor_id, "PROFILE_TRANSITION", {
            "from": current, "to": target, "resealed": reseal, "cli_authorized": bool(cli_authorized), "stepup_ticket_id": stepup_ticket_id,
            "concurrent_changes_sealed": concurrent[:50],
        })
        if concurrent:  # a file changed between the preflight scan and the checkpoint scan
            raise PermissionError(f"NOMOS_PROFILE_RESEAL_SEALED_CONCURRENT_CHANGES: profile is now {target}; checkpoint {seq_after} also sealed {concurrent[:5]}; review them")
        return CONFORMITY_BANNERS[target]

    @staticmethod
    def evaluate_constitutional_invariants(ctx: ScanContext) -> list[SurfaceFinding]:
        findings: list[SurfaceFinding] = []
        txt = ctx.content_text or ""
        txt_cf = txt.casefold()

        # CORE-VALUES §11.2: ALL CAPS visual accessibility neutrality (never penalized as anger/yelling)
        # Explicitly verified by ensuring uppercase text triggers zero tone warnings.

        # CORE-VALUES §11.1: #1 ZERO REMARKS check on assistant output gates
        if ctx.action_type == "STOP_GATE":
            for pat in FLATTERY_PATTERNS:
                if pat in txt_cf:
                    findings.append(
                        SurfaceFinding(
                            surface_id="CONSTITUTION_11_1",
                            severity="WARN",
                            code="ZERO_REMARKS_VIOLATION",
                            message="Personal remark or flattery phrase detected in assistant output (§11.1).",
                            remediation="Remove flattery/remarks and provide concise factual content.",
                            standards_refs=("CORE-VALUES-MASTER.md#11.1",),
                        )
                    )
                    break

        # CORE-VALUES §11.2: Wallet / chain feature gate requires explicit owner confirmation
        if not ctx.metadata.get("owner_web3_approved", False):
            for kw in WALLET_FEATURE_PATTERNS:
                if kw in txt_cf:
                    findings.append(
                        SurfaceFinding(
                            surface_id="CONSTITUTION_11_2",
                            severity="HIGH",
                            code="WEB3_WALLET_STEPUP_REQUIRED",
                            message=f"Web3/wallet keyword '{kw}' requires explicit owner step-up confirmation (§11.2).",
                            remediation="Approve step-up ticket via ./nomos approve <ticket_id> if intentional.",
                            standards_refs=("CORE-VALUES-MASTER.md#11.2", "IMDA-AGENT-C2"),
                        )
                    )
                    break

        # CORE-VALUES §6.1 / §6.2: Non-intrusive, non-judgmental constructive terminology suggestion
        for idiom, replacement in VIOLENT_CODE_IDIOMS.items():
            if idiom in txt_cf:
                findings.append(
                    SurfaceFinding(
                        surface_id="CONSTITUTION_6_1",
                        severity="INFO",
                        code="CONSTRUCTIVE_TERMINOLOGY_SUGGESTION",
                        message=f"Optional nonviolent identifier alternative available: '{idiom}' -> '{replacement}' (§6.1/§6.2).",
                        remediation=f"Consider '{replacement}' where compatible with external APIs.",
                        standards_refs=("CORE-VALUES-MASTER.md#6.1", "CORE-VALUES-MASTER.md#6.2"),
                    )
                )

        # CORE-VALUES §7 / §10 (F57 Epistemic Gate): Block unsubstantiated CONFIRMED_DATA_BREACH claims
        if "confirmed_data_breach" in txt_cf and not ctx.metadata.get("measured_access_log_hash"):
            findings.append(
                SurfaceFinding(
                    surface_id="CONSTITUTION_7_F57",
                    severity="CRITICAL",
                    code="F57_UNVERIFIED_BREACH_CONFESSION",
                    message="CONFIRMED_DATA_BREACH asserted without primary measured_access_log_hash (§7/§10).",
                    epistemic_tier="UNVERIFIED_HYPOTHESIS",
                    remediation="Classify as SUSPECTED_SECURITY_EXPOSURE until primary forensic log hash is verified.",
                    standards_refs=("CORE-VALUES-MASTER.md#7", "NIST-AI-600-1-Confabulation", "GDPR-Art-33"),
                )
            )
        return findings

    def evaluate_context(self, ctx: ScanContext) -> GateDecision:
        profile = ctx.governance_profile if ctx.governance_profile in PROFILE_RANKS else self.get_active_profile()
        norm_ctx = ScanContext(
            action_type=ctx.action_type,
            tool_name=ctx.tool_name,
            target_path=ctx.target_path,
            content_text=ctx.content_text,
            actor_id=ctx.actor_id,
            vendor_model=ctx.vendor_model,
            governance_profile=profile,
            delegation_depth=ctx.delegation_depth,
            delegation_chain=ctx.delegation_chain,
            token_amplification_ratio=ctx.token_amplification_ratio,
            metadata=dict(ctx.metadata),
        )
        rules = self.load_domain_rules()
        all_findings: list[SurfaceFinding] = self.evaluate_constitutional_invariants(norm_ctx)

        for mod_name in DOMAIN_PIPELINE_ORDER:
            try:
                mod = importlib.import_module(f"engine.domains.{mod_name}")
            except ModuleNotFoundError as exc:
                if exc.name != f"engine.domains.{mod_name}":  # a shipped engine whose dependency is missing must not skip silently
                    raise
                continue
            eval_fn = getattr(mod, "evaluate", None)
            if callable(eval_fn):
                all_findings.extend(eval_fn(norm_ctx, rules))

        has_critical = any(f.severity == "CRITICAL" for f in all_findings)
        high_findings = [f for f in all_findings if f.severity == "HIGH"]
        requires_stepup = (not has_critical) and len(high_findings) > 0
        allowed = (not has_critical) and (not requires_stepup)
        stepup_reason = high_findings[0].message if requires_stepup else ""
        sem_target = norm_ctx.target_path or norm_ctx.tool_name or "consequential-action"
        return GateDecision(
            allowed=allowed,
            requires_stepup=requires_stepup,
            profile=profile,
            conformity_banner=CONFORMITY_BANNERS[profile],
            findings=tuple(all_findings),
            stepup_reason=stepup_reason,
            semantic_target=sem_target,
        )


def _reduced(records: dict[str, dict[str, Any]]) -> dict[str, tuple[Any, ...]]:
    """FILE/DIR records reduced to what a reseal must not change silently; inode, mtime and xattr names vary without edits."""
    return {k: (r.get("sha256"), r.get("mode"), r.get("uid"), r.get("gid")) for k, r in records.items()}


def run_cli_profile_transition(gate: PolicyGate, raw_target: str, ticket: str = "") -> tuple[int, str]:
    """Shared `nomos profile` / `compliahead profile` step-up flow (CLAUDE-AUD-24, AUD-02 parity with init/seal/lease).
    Returns (exit code, stdout JSON or stderr message)."""
    sr = importlib.import_module("engine.stepup_review")  # lazy: absent from the phase-8 staged bundle
    target = raw_target.strip().lower()
    try:
        if target not in PROFILE_RANKS:
            raise ValueError(f"Unknown governance profile: {raw_target}")
        current, sealed = gate.get_active_profile(), sr.has_existing_checkpoint_seal(gate.ledger)
        tkt, consumed = ticket or "", None
        if target == current:
            return 0, json.dumps({"profile": target, "conformity": CONFORMITY_BANNERS[target], "resealed": False}, indent=2)
        if PROFILE_RANKS[target] < PROFILE_RANKS[current]:
            diff_sha = hashlib.sha256(f"DOWNGRADE:{current}->{target}".encode("utf-8")).hexdigest()
            tkt = sr.authorize_cli_governance_action(gate.ledger, f"CLI profile downgrade ({current} -> {target})", diff_sha, "downgrade-profile", tkt)
            consumed = (tkt, diff_sha, "downgrade-profile")
        elif sealed:
            diff_sha = hashlib.sha256(f"cli:profile|{current}->{target}".encode("utf-8")).hexdigest()
            tkt = sr.authorize_cli_governance_action(gate.ledger, f"CLI profile transition ({current} -> {target})", diff_sha, "transition-profile", tkt)
            consumed = (tkt, diff_sha, "transition-profile")
        banner = gate.transition_profile(target, actor_id="CLI_OWNER", stepup_ticket_id=tkt, reseal_checkpoint=sealed, cli_authorized=True)
        if consumed:
            sr.consume_stepup_ticket(gate.ledger, *consumed)
    except (OSError, ValueError) as exc:  # PermissionError is an OSError
        return 2, str(exc)
    return 0, json.dumps({"profile": target, "conformity": banner, "resealed": sealed}, indent=2)
