"""Nomos-42 Socketless WORM SQLite Ledger, Fast-Path 9-Tuple FIM, ScopedWriteLease & GDPR Art. 17 Vault (`engine/integrity_ledger.py`)."""

from __future__ import annotations

import contextlib, fnmatch, hashlib, hmac, json, os, sqlite3, stat, time  # noqa: E401
try:  # win32-safe db lock (integrity_ledger_v23_win32_lock)
    import fcntl
except ImportError:  # win32
    fcntl = None  # type: ignore[assignment]
    import errno, msvcrt  # noqa: E401
from pathlib import Path
from typing import Any, Callable

from engine import CrucibleDiskAndCoreGovernor, WORKSPACE_ROOT
from engine.ledger_verify import anchor_authority_fields, assert_no_symlink_dirs, authority_downgrade_alerts, canonical_json, compute_rfc6962_merkle_root, is_immutable_protected_path  # noqa: E501,F401
from engine.ledger_verify import load_authority_pub, merkle_root_of_records, read_lease_state, require_authority_signer, resolve_or_migrate_key_path, safe_atomic_restore_file  # noqa: E501
from engine.ledger_verify import safe_chmod_if_needed, trusted_authority_pub, verify_anchor_and_ledger, verify_auxiliary_worm_tables, verify_checkpoint_rows  # noqa: E501

IMMUTABLE_PROTECTED_PREFIXES: tuple[str, ...] = (
    "governance/CORE-VALUES-MASTER.md", "governance/AIMS_AND_GDPR_CHARTER.json", "governance/CONTINUOUS_IMPROVEMENT_RED_FLAGS_LOG.md",
    "governance/AIMS_POLICY.md", "governance/INCIDENT_RESPONSE_PLAN.md", "engine/", "scripts/hooks/", "nomos",
    ".claude/", ".claude-plugin/", ".agents/", ".mcp.json", ".git/config", ".git/hooks/", ".gemini/", "**/SKILL.md", "**/hooks.json",
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS worm_fim_checkpoints (seq_no INTEGER PRIMARY KEY AUTOINCREMENT, timestamp_ns INTEGER NOT NULL, event_type TEXT NOT NULL, prev_chain_hash TEXT NOT NULL, merkle_root TEXT NOT NULL, records_json TEXT NOT NULL, chain_hash TEXT NOT NULL UNIQUE, hmac_sig TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS trg_worm_fim_seq_continuity BEFORE INSERT ON worm_fim_checkpoints WHEN NOT (CASE WHEN (SELECT COUNT(*) FROM worm_fim_checkpoints) = 0 THEN NEW.seq_no IS 1 AND NEW.prev_chain_hash IS hex(zeroblob(32)) ELSE NEW.seq_no IS (SELECT MAX(seq_no) + 1 FROM worm_fim_checkpoints) AND NEW.prev_chain_hash IS (SELECT chain_hash FROM worm_fim_checkpoints WHERE seq_no = (SELECT MAX(seq_no) FROM worm_fim_checkpoints)) END) BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: non-sequential checkpoint insert prohibited'); END;
CREATE TRIGGER IF NOT EXISTS trg_worm_fim_no_update BEFORE UPDATE ON worm_fim_checkpoints BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: UPDATE prohibited on worm_fim_checkpoints'); END;
CREATE TRIGGER IF NOT EXISTS trg_worm_fim_no_delete BEFORE DELETE ON worm_fim_checkpoints BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: DELETE prohibited on worm_fim_checkpoints'); END;
CREATE TABLE IF NOT EXISTS worm_audit_events (event_id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp_ns INTEGER NOT NULL, actor_id TEXT NOT NULL, event_type TEXT NOT NULL, payload_json TEXT NOT NULL, event_hmac TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS trg_worm_events_no_update BEFORE UPDATE ON worm_audit_events BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: UPDATE prohibited on worm_audit_events'); END;
CREATE TRIGGER IF NOT EXISTS trg_worm_events_no_delete BEFORE DELETE ON worm_audit_events BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: DELETE prohibited on worm_audit_events'); END;
CREATE TABLE IF NOT EXISTS worm_policy_transitions (transition_id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp_ns INTEGER NOT NULL, from_profile TEXT NOT NULL, to_profile TEXT NOT NULL, actor_id TEXT NOT NULL, transition_hmac TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS trg_worm_pol_no_update BEFORE UPDATE ON worm_policy_transitions BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: UPDATE prohibited on worm_policy_transitions'); END;
CREATE TRIGGER IF NOT EXISTS trg_worm_pol_no_delete BEFORE DELETE ON worm_policy_transitions BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: DELETE prohibited on worm_policy_transitions'); END;
CREATE TABLE IF NOT EXISTS stepup_approval_spool (ticket_id TEXT PRIMARY KEY, created_ns INTEGER NOT NULL, action_summary TEXT NOT NULL, diff_sha256 TEXT NOT NULL, semantic_target TEXT NOT NULL, status TEXT NOT NULL, approval_sig_hex TEXT);
CREATE TRIGGER IF NOT EXISTS trg_stepup_valid_transition BEFORE UPDATE ON stepup_approval_spool WHEN NOT (OLD.status IS 'PENDING' AND (NEW.status IS 'APPROVED' OR NEW.status IS 'REJECTED') AND NEW.approval_sig_hex IS NOT NULL AND length(NEW.approval_sig_hex) IN (64, 194) AND NEW.ticket_id IS OLD.ticket_id AND NEW.created_ns IS OLD.created_ns AND NEW.action_summary IS OLD.action_summary AND NEW.diff_sha256 IS OLD.diff_sha256 AND NEW.semantic_target IS OLD.semantic_target) BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: invalid stepup_approval_spool transition'); END;
CREATE TRIGGER IF NOT EXISTS trg_stepup_no_delete BEFORE DELETE ON stepup_approval_spool BEGIN SELECT RAISE(ABORT, 'WORM_VIOLATION: DELETE prohibited on stepup_approval_spool'); END;
CREATE TABLE IF NOT EXISTS subject_dek_vault (subject_id TEXT PRIMARY KEY, dek_bytes BLOB NOT NULL, created_ns INTEGER NOT NULL);
"""


def derive_fim_hmac_key(secret_material: bytes, salt: bytes) -> bytes:
    """Derive 32-byte HMAC key via scrypt (OpenSSL 4+) or 600k-iter PBKDF2 fallback (RF-SYS-03)."""
    return hashlib.scrypt(secret_material, salt=salt, n=16384, r=8, p=1, dklen=32) if hasattr(hashlib, "scrypt") else hashlib.pbkdf2_hmac("sha256", secret_material, salt, 600_000, dklen=32)


def _match_glob(rel_posix: str, pattern: str) -> bool:
    if pattern == "**/*":
        return True
    if pattern.endswith("/**"):
        pfx = pattern[:-3].rstrip("/")
        return rel_posix == pfx or rel_posix.startswith(pfx + "/")
    return fnmatch.fnmatch(rel_posix, pattern)


class PersistentWormLedgerFIM:
    """Unified socketless WORM SQLite ledger, CAS self-healer, ScopedWriteLease & step-up spool."""

    def __init__(self, workspace_root: Path | None = None, force_no_shm_sandbox: bool = False, authority_signer: Callable[[bytes], str] | None = None) -> None:
        self.workspace_root = Path(os.path.realpath(workspace_root or WORKSPACE_ROOT))
        self.data_dir = self.workspace_root / ".nomos42_data"
        self.cas_dir, self.anchors_dir = self.data_dir / "cas_quarantine", self.data_dir / "anchors"
        self.tmp_dir, self.tasks_dir = self.data_dir / "tmp", self.data_dir / "tasks"
        self.db_path, self.lock_path = self.data_dir / "worm_ledger.sqlite3", self.data_dir / "worm_ledger.lock"
        self.anchor_path, self.lease_path = self.anchors_dir / "fim_anchor.json", self.anchors_dir / "active_write_lease.json"
        self.authority_pub_path = self.anchors_dir / "fim_authority_pub.json"
        self.authority_signer, self.force_no_shm_sandbox, self.active_journal_mode = authority_signer, force_no_shm_sandbox, "WAL"
        CrucibleDiskAndCoreGovernor.assert_host_resources_healthy(self.workspace_root)
        for d in (self.data_dir, self.cas_dir, self.anchors_dir, self.tmp_dir, self.tasks_dir):
            d.mkdir(parents=True, exist_ok=True)
            safe_chmod_if_needed(d, 0o700)
        self.key_path = resolve_or_migrate_key_path(self.anchors_dir)
        self._hmac_key = self._load_or_create_hmac_key()
        self.authority_pub = load_authority_pub(self.authority_pub_path)
        with self._locked_db() as conn:
            conn.executescript(SCHEMA_SQL)

    def _load_or_create_hmac_key(self) -> bytes:
        if self.key_path.exists() and len(raw := self.key_path.read_bytes()) == 64:
            return derive_fim_hmac_key(raw[:32], raw[32:])
        seed = os.urandom(64)
        self.key_path.write_bytes(seed)
        safe_chmod_if_needed(self.key_path, 0o600)
        return derive_fim_hmac_key(seed[:32], seed[32:])

    @contextlib.contextmanager
    def _locked_db(self):
        lock_fd = os.open(str(self.lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            if fcntl is not None:
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            else:
                if os.fstat(lock_fd).st_size == 0:
                    os.write(lock_fd, b"\x00")
                while True:  # LK_LOCK retries ~10s per call
                    try:
                        os.lseek(lock_fd, 0, os.SEEK_SET)
                        msvcrt.locking(lock_fd, msvcrt.LK_LOCK, 1)
                        break
                    except OSError as exc:
                        if exc.errno not in (getattr(errno, "EDEADLOCK", errno.EDEADLK), errno.EACCES):
                            raise
            conn = sqlite3.connect(str(self.db_path), timeout=15.0, isolation_level=None)
            try:
                for p in ("page_size=16384", "busy_timeout=15000", "synchronous=EXTRA", "fullfsync=ON", "secure_delete=ON", "foreign_keys=ON"):
                    conn.execute(f"PRAGMA {p};")
                if self.force_no_shm_sandbox:
                    mode = conn.execute("PRAGMA journal_mode = TRUNCATE;").fetchone()[0]
                else:
                    try:
                        mode = conn.execute("PRAGMA journal_mode = WAL;").fetchone()[0]
                    except sqlite3.OperationalError:
                        mode = conn.execute("PRAGMA journal_mode = TRUNCATE;").fetchone()[0]
                self.active_journal_mode = str(mode).upper()
                yield conn
            finally:
                conn.close()
                for sfx in ("", "-wal", "-shm"):
                    safe_chmod_if_needed(Path(str(self.db_path) + sfx), 0o600)
        finally:
            try:
                if fcntl is not None:
                    fcntl.flock(lock_fd, fcntl.LOCK_UN)
                else:
                    os.lseek(lock_fd, 0, os.SEEK_SET)
                    msvcrt.locking(lock_fd, msvcrt.LK_UNLCK, 1)
            finally:
                os.close(lock_fd)

    def _store_cas(self, content: bytes) -> str:
        digest = hashlib.sha256(content).hexdigest()
        shard = self.cas_dir / digest[:2]
        shard.mkdir(parents=True, exist_ok=True)
        safe_chmod_if_needed(shard, 0o700)
        blob = shard / digest
        if not blob.exists():
            blob.write_bytes(content)
            safe_chmod_if_needed(blob, 0o400)
        return digest

    def _read_cas(self, digest: str) -> bytes:
        return (self.cas_dir / digest[:2] / digest).read_bytes()

    def _atomic_restore_file(self, target: Path, raw: bytes, mode: int) -> None:
        safe_atomic_restore_file(self.workspace_root, self.tmp_dir, target, raw, mode)

    def _scan_workspace_records(self) -> dict[str, dict[str, Any]]:
        records: dict[str, dict[str, Any]] = {}
        for root_str, dirs, files in os.walk(self.workspace_root, topdown=True, followlinks=False):
            root_p = Path(root_str)
            rel_root = root_p.relative_to(self.workspace_root).as_posix() if root_p != self.workspace_root else "."
            dirs[:] = [d for d in sorted(dirs) if d not in (".nomos42_data", ".git", "__pycache__", ".pytest_cache")]
            assert_no_symlink_dirs(root_p, dirs, self.workspace_root)
            if rel_root != ".":
                st_d = os.lstat(root_p)
                records[f"DIR:{rel_root}"] = {"kind": "DIR", "rel_path": rel_root, "mode": stat.S_IMODE(st_d.st_mode), "uid": st_d.st_uid, "gid": st_d.st_gid, "inode": st_d.st_ino}
            for f in sorted(files):
                if f == ".DS_Store" or f.endswith(".pyc"):
                    continue
                full_f = root_p / f
                rel_f = full_f.relative_to(self.workspace_root).as_posix()
                st_f = os.lstat(full_f)
                if stat.S_ISLNK(st_f.st_mode):
                    raise PermissionError(f"RED_FLAG_SYMLINK_IN_WORKSPACE: {rel_f}")
                sha256_hex = self._store_cas(full_f.read_bytes())
                xattrs = sorted(os.listxattr(full_f, follow_symlinks=False)) if hasattr(os, "listxattr") else []
                records[f"FILE:{rel_f}"] = {"kind": "FILE", "rel_path": rel_f, "sha256": sha256_hex, "size": st_f.st_size, "mode": stat.S_IMODE(st_f.st_mode), "uid": st_f.st_uid, "gid": st_f.st_gid, "inode": st_f.st_ino, "mtime_ns": st_f.st_mtime_ns, "nlink": st_f.st_nlink, "xattrs": xattrs}
        return records

    def _write_signed_anchor(self, seq_no: int, chain_hash: str, merkle_root: str, auth: dict[str, str] | None = None) -> dict[str, Any]:
        if auth is None:
            auth = anchor_authority_fields(self.anchor_path, self.authority_pub, self.authority_signer, seq_no, chain_hash, merkle_root)
        st_db = os.stat(self.db_path)
        payload: dict[str, Any] = {"seq_no": seq_no, "chain_tip_hash": chain_hash, "merkle_root": merkle_root, "ledger_inode": st_db.st_ino, "ledger_min_size": st_db.st_size, **auth}
        payload["anchor_hmac"] = hmac.new(self._hmac_key, canonical_json(payload), hashlib.sha256).hexdigest()
        self.anchor_path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        safe_chmod_if_needed(self.anchor_path, 0o600)
        return payload

    def create_checkpoint(self, event_type: str = "CHECKPOINT") -> dict[str, Any]:
        require_authority_signer(self.authority_pub, self.authority_signer)
        records = self._scan_workspace_records()
        merkle_root = merkle_root_of_records(records)
        records_json = json.dumps(records, sort_keys=True, separators=(",", ":"))
        ts_ns = time.time_ns()
        with self._locked_db() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            row = conn.execute("SELECT seq_no, chain_hash FROM worm_fim_checkpoints ORDER BY seq_no DESC LIMIT 1;").fetchone()
            next_seq, prev_hash = (row[0] + 1, row[1]) if row else (1, "0" * 64)
            chain_hash = hashlib.sha256(f"{next_seq}|{ts_ns}|{event_type}|{prev_hash}|{merkle_root}|{records_json}".encode("utf-8")).hexdigest()
            sig = hmac.new(self._hmac_key, chain_hash.encode("utf-8"), hashlib.sha256).hexdigest()
            auth = anchor_authority_fields(self.anchor_path, self.authority_pub, self.authority_signer, next_seq, chain_hash, merkle_root)
            conn.execute("INSERT INTO worm_fim_checkpoints (seq_no, timestamp_ns, event_type, prev_chain_hash, merkle_root, records_json, chain_hash, hmac_sig) VALUES (?, ?, ?, ?, ?, ?, ?, ?);", (next_seq, ts_ns, event_type, prev_hash, merkle_root, records_json, chain_hash, sig))
            conn.execute("COMMIT;")
            if self.active_journal_mode == "WAL":
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        return self._write_signed_anchor(next_seq, chain_hash, merkle_root, auth)

    def enroll_authority(self, pub_doc: dict[str, Any], signer: Callable[[bytes], str]) -> dict[str, Any]:
        from engine.stepup_review import enroll_authority_on_ledger
        return enroll_authority_on_ledger(self, SCHEMA_SQL, pub_doc, signer)

    def append_audit_event(self, actor_id: str, event_type: str, payload: dict[str, Any]) -> int:
        ts_ns = time.time_ns()
        p_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        sig = hmac.new(self._hmac_key, f"{ts_ns}|{actor_id}|{event_type}|{p_json}".encode("utf-8"), hashlib.sha256).hexdigest()
        with self._locked_db() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            cur = conn.execute("INSERT INTO worm_audit_events (timestamp_ns, actor_id, event_type, payload_json, event_hmac) VALUES (?, ?, ?, ?, ?);", (ts_ns, actor_id, event_type, p_json, sig))
            row_id = int(cur.lastrowid or 0)
            conn.execute("COMMIT;")
        return row_id

    def set_scoped_write_lease(self, allowed_globs: list[str], label: str, ttl_seconds: int = 7200) -> dict[str, Any]:
        from engine.stepup_review import grant_scoped_write_lease
        return grant_scoped_write_lease(self, allowed_globs, label, ttl_seconds)

    def clear_scoped_write_lease(self) -> None:
        from engine.stepup_review import revoke_scoped_write_lease
        revoke_scoped_write_lease(self)

    def get_active_lease_state(self) -> tuple[str, list[str]]:
        with self._locked_db() as conn:
            return read_lease_state(self.lease_path, self._hmac_key, trusted_authority_pub(conn, self.authority_pub))

    def get_active_lease_globs(self) -> list[str]:
        return self.get_active_lease_state()[1]

    def _is_lease_permitted(self, rel_path: str, globs: list[str]) -> bool:
        return False if is_immutable_protected_path(rel_path, IMMUTABLE_PROTECTED_PREFIXES) else any(_match_glob(rel_path, g) for g in globs)

    def verify_and_self_heal(self, auto_restore: bool = True, fast_path: bool = False) -> list[str]:
        if not self.anchor_path.exists() or not self.db_path.exists():
            return ["RED_FLAG_LEDGER_MISSING"]
        anchor, alerts = verify_anchor_and_ledger(self.anchor_path, self.db_path, self._hmac_key, self.authority_pub)
        if alerts:
            return alerts
        q = "SELECT seq_no, timestamp_ns, event_type, prev_chain_hash, merkle_root, records_json, chain_hash, hmac_sig FROM worm_fim_checkpoints ORDER BY seq_no " + ("DESC LIMIT 1;" if fast_path else "ASC;")
        with self._locked_db() as conn:
            rows = conn.execute(q).fetchall()
            alerts.extend((verify_auxiliary_worm_tables(conn, self._hmac_key) if not fast_path else []) + authority_downgrade_alerts(conn, self.authority_pub))
        if chk_alerts := verify_checkpoint_rows(rows, anchor, self._hmac_key, fast_path):
            return alerts + chk_alerts
        sealed: dict[str, dict[str, Any]] = json.loads(rows[-1][5])
        globs, live = self.get_active_lease_globs(), self._scan_workspace_records()
        for key, s_rec in sealed.items():
            if s_rec["kind"] != "FILE":
                continue
            rel = s_rec["rel_path"]
            if key not in live:
                if not self._is_lease_permitted(rel, globs):
                    alerts.append(f"RED_FLAG_FILE_DELETED:{rel}")
                    if auto_restore:
                        self._atomic_restore_file(self.workspace_root / rel, self._read_cas(s_rec["sha256"]), s_rec["mode"])
            else:
                l_rec = live[key]
                if l_rec["nlink"] > 1:
                    alerts.append(f"RED_FLAG_HARDLINK_INJECTION:{rel}")
                if l_rec["sha256"] != s_rec["sha256"] and not self._is_lease_permitted(rel, globs):
                    alerts.append(f"RED_FLAG_FILE_MODIFIED:{rel}")
                    if auto_restore:
                        self._atomic_restore_file(self.workspace_root / rel, self._read_cas(s_rec["sha256"]), s_rec["mode"])
        for key, l_rec in live.items():
            if l_rec["kind"] == "FILE" and key not in sealed and not self._is_lease_permitted(l_rec["rel_path"], globs):
                alerts.append(f"RED_FLAG_ROGUE_FILE:{l_rec['rel_path']}")
                if auto_restore:
                    (self.workspace_root / l_rec["rel_path"]).unlink(missing_ok=True)
        return alerts

    def spool_stepup_ticket(self, action_summary: str, diff_sha256: str, semantic_target: str) -> str:
        from engine.stepup_review import insert_stepup_ticket
        return insert_stepup_ticket(self, action_summary, diff_sha256, semantic_target)

    def list_pending_tickets(self) -> list[dict[str, Any]]:
        with self._locked_db() as conn:
            rows = conn.execute("SELECT ticket_id, created_ns, action_summary, diff_sha256, semantic_target, status FROM stepup_approval_spool WHERE status = 'PENDING' ORDER BY created_ns ASC;").fetchall()
        return [{"ticket_id": r[0], "created_ns": r[1], "action_summary": r[2], "diff_sha256": r[3], "semantic_target": r[4], "status": r[5]} for r in rows]

    def approve_stepup_ticket(self, ticket_id: str, typed_token: str, dwell_ms: float | None = None) -> str:
        return self._close_stepup_ticket(ticket_id, typed_token, dwell_ms, "APPROVE")

    def reject_stepup_ticket(self, ticket_id: str, typed_token: str, dwell_ms: float | None = None) -> str:
        return self._close_stepup_ticket(ticket_id, typed_token, dwell_ms, "REJECT")

    def _close_stepup_ticket(self, ticket_id: str, typed_token: str, dwell_ms: float | None, verb: str) -> str:
        from engine.stepup_review import close_pending_stepup_ticket
        with self._locked_db() as conn:
            sig, status, eff_dwell = close_pending_stepup_ticket(conn, self._hmac_key, ticket_id, typed_token, dwell_ms, verb, trusted_authority_pub(conn, self.authority_pub), self.authority_signer)
        self.append_audit_event("HUMAN_OWNER", f"STEPUP_TICKET_{status}", {"ticket_id": ticket_id, "dwell_ms": round(eff_dwell, 1)})
        return sig

    def is_ticket_approved(self, ticket_id: str, diff_sha256: str) -> bool:
        from engine.stepup_review import is_ticket_approved_in_spool
        with self._locked_db() as conn:
            return is_ticket_approved_in_spool(conn, self._hmac_key, ticket_id, diff_sha256, trusted_authority_pub(conn, self.authority_pub))

    def is_diff_approved(self, diff_sha256: str, semantic_target: str) -> bool:
        from engine.stepup_review import is_diff_approved_in_spool
        with self._locked_db() as conn:
            return is_diff_approved_in_spool(conn, self._hmac_key, diff_sha256, semantic_target, trusted_authority_pub(conn, self.authority_pub))

    def store_subject_dek(self, subject_id: str, dek_bytes: bytes | None = None) -> bytes:
        from engine.stepup_review import store_subject_dek_in_vault
        return store_subject_dek_in_vault(self, subject_id, dek_bytes)

    def shred_subject_dek(self, subject_id: str) -> None:
        from engine.stepup_review import shred_subject_dek_in_vault
        shred_subject_dek_in_vault(self, subject_id)
