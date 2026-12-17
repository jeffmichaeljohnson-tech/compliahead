"""
Nomos-42 Braid-Merkle DAG-CRDT Cloud Control Plane & $0.00/mo BudgetQuotaGuard (`sovereign_control_plane.py`).
- Resolves multi-device offline/online causal history via Braid-HTTP / Merkle-DAG CRDT nodes (`F35`, `F38`).
- Compresses 5,000 local WORM events into 1 RFC 6962 Epoch Merkle Root (99.98% row reduction).
- Enforces an unbypassable 80% Free-Tier Soft-Cap Tripwire (`LOCAL_ONLY_SOVEREIGN_MODE`) guaranteeing
  $0.00/mo cloud spend with zero credit card required (`F55`).
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import re
import threading
import time
from typing import Any

from engine.integrity_ledger import compute_rfc6962_merkle_root

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


@dataclasses.dataclass(frozen=True)
class BraidDAGNode:
    """Immutable causal node in the Braid-Merkle DAG-CRDT."""

    node_hash: str
    device_id: str
    parent_hashes: tuple[str, ...]
    epoch_merkle_root: str
    events_rolled_up: int
    timestamp_ns: int
    hmac_sig: str
    device_epoch_seq: int = 1


class BudgetQuotaGuard:
    """
    Guarantees $0.00/mo cloud operation on Supabase/Cloudflare free tiers (`F55`).
    - Default limits reflect Supabase Free Tier: 500 MB DB, 500,000 Edge invocations/mo, 5 GB egress/mo.
    - Trips into `LOCAL_ONLY_SOVEREIGN_MODE` at >= 80.0% utilization on any dimension.
    """

    FREE_TIER_DB_BYTES = 500 * 1024 * 1024
    FREE_TIER_EDGE_INVOCATIONS = 500_000
    FREE_TIER_EGRESS_BYTES = 5 * 1024 * 1024 * 1024
    SOFT_CAP_RATIO = 0.80

    def __init__(
        self,
        *,
        db_bytes_used: int = 0,
        edge_invocations_used: int = 0,
        egress_bytes_used: int = 0,
        batch_rollup_size: int = 5000,
    ) -> None:
        for name, val in (
            ("db_bytes_used", db_bytes_used),
            ("edge_invocations_used", edge_invocations_used),
            ("egress_bytes_used", egress_bytes_used),
        ):
            if not _is_nonneg_int(val):
                raise ValueError(f"INVALID_QUOTA_COUNTER:{name}")
        if isinstance(batch_rollup_size, bool) or not isinstance(batch_rollup_size, int) or batch_rollup_size < 1:
            raise ValueError("INVALID_BATCH_ROLLUP_SIZE")
        self._lock = threading.RLock()
        self.db_bytes_used = int(db_bytes_used)
        self.edge_invocations_used = int(edge_invocations_used)
        self.egress_bytes_used = int(egress_bytes_used)
        self.batch_rollup_size = int(batch_rollup_size)
        self.zero_credit_card_required = True

    def utilization_ratios(self) -> dict[str, float]:
        with self._lock:
            return {
                "db_storage": self.db_bytes_used / self.FREE_TIER_DB_BYTES,
                "edge_invocations": self.edge_invocations_used / self.FREE_TIER_EDGE_INVOCATIONS,
                "egress_bandwidth": self.egress_bytes_used / self.FREE_TIER_EGRESS_BYTES,
            }

    def can_sync_to_cloud(self, payload_bytes: int = 256) -> dict[str, Any]:
        if not _is_nonneg_int(payload_bytes):
            raise ValueError("INVALID_PAYLOAD_BYTES")
        with self._lock:
            projected_db = (self.db_bytes_used + payload_bytes) / self.FREE_TIER_DB_BYTES
            projected_inv = (self.edge_invocations_used + 1) / self.FREE_TIER_EDGE_INVOCATIONS
            projected_egr = (self.egress_bytes_used + payload_bytes) / self.FREE_TIER_EGRESS_BYTES
            peak = max(projected_db, projected_inv, projected_egr)
            tripped = peak >= self.SOFT_CAP_RATIO
            return {
                "cloud_sync_allowed": not tripped,
                "operating_mode": "LOCAL_ONLY_SOVEREIGN_MODE" if tripped else "HYBRID_MERKLE_ROLLUP_SYNC",
                "peak_utilization_ratio": round(peak, 6),
                "soft_cap_ratio": self.SOFT_CAP_RATIO,
                "estimated_monthly_cost_usd": 0.0,
                "rollup_compression_ratio": round(1.0 - (1.0 / self.batch_rollup_size), 6),
            }

    def record_epoch_sync(self, payload_bytes: int = 256) -> dict[str, Any]:
        with self._lock:
            gate = self.can_sync_to_cloud(payload_bytes)
            if not gate["cloud_sync_allowed"]:
                return gate
            self.db_bytes_used += payload_bytes
            self.edge_invocations_used += 1
            self.egress_bytes_used += payload_bytes
            return self.can_sync_to_cloud(0)


class BraidMerkleDAGCRDT:
    """
    Causal Braid-Merkle DAG-CRDT synchronizing multi-device WORM ledger epochs without central lock-in.
    Detects equivocation / split-brain forks (`F35`) and merges concurrent device frontiers deterministically (`F38`).
    """

    MAX_DAG_NODES = 10_000

    def __init__(self, cluster_hmac_key: bytes, quota_guard: BudgetQuotaGuard | None = None) -> None:
        if not isinstance(cluster_hmac_key, (bytes, bytearray)) or len(cluster_hmac_key) < 16:
            raise ValueError("cluster_hmac_key must be >= 16 bytes")
        self._lock = threading.RLock()
        self._hmac_key = bytes(cluster_hmac_key)
        self.quota_guard = quota_guard or BudgetQuotaGuard()
        self.nodes: dict[str, BraidDAGNode] = {}
        self._device_seq_seen: dict[tuple[str, int], str] = {}

    def frontier_heads(self) -> tuple[str, ...]:
        """Return all current DAG tip hashes (nodes not referenced as a parent by any other node)."""
        with self._lock:
            referenced: set[str] = set()
            for n in self.nodes.values():
                referenced.update(n.parent_hashes)
            tips = sorted(h for h in self.nodes if h not in referenced)
            return tuple(tips)

    def create_epoch_rollup_node(
        self,
        *,
        device_id: str,
        device_epoch_seq: int,
        local_event_digests: list[bytes],
        parent_hashes: tuple[str, ...] | None = None,
        timestamp_ns: int | None = None,
    ) -> BraidDAGNode:
        if isinstance(device_epoch_seq, bool) or not isinstance(device_epoch_seq, int) or device_epoch_seq < 1:
            raise ValueError("INVALID_DEVICE_EPOCH_SEQ")
        if not isinstance(device_id, str) or not device_id.strip():
            raise ValueError("INVALID_DEVICE_ID")
        if timestamp_ns is not None and not _is_nonneg_int(timestamp_ns):
            raise ValueError("INVALID_TIMESTAMP_NS")
        with self._lock:
            parents = tuple(sorted(set(parent_hashes if parent_hashes is not None else self.frontier_heads())))
            for p in parents:
                if p not in self.nodes:
                    raise ValueError(f"BRAID_UNKNOWN_PARENT_HASH:{p}")
            merkle_root = compute_rfc6962_merkle_root(local_event_digests)
            ts_ns = time.time_ns() if timestamp_ns is None else timestamp_ns
            canonical_body = json.dumps(
                {
                    "device_epoch_seq": device_epoch_seq,
                    "device_id": device_id,
                    "epoch_merkle_root": merkle_root,
                    "events_rolled_up": len(local_event_digests),
                    "parent_hashes": list(parents),
                    "timestamp_ns": ts_ns,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            node_hash = hashlib.sha256(canonical_body).hexdigest()
            sig = hmac.new(self._hmac_key, node_hash.encode("utf-8"), hashlib.sha256).hexdigest()
            node = BraidDAGNode(
                node_hash=node_hash,
                device_id=device_id,
                parent_hashes=parents,
                epoch_merkle_root=merkle_root,
                events_rolled_up=len(local_event_digests),
                timestamp_ns=ts_ns,
                hmac_sig=sig,
                device_epoch_seq=device_epoch_seq,
            )
            self.ingest_remote_node(node, device_epoch_seq=device_epoch_seq)
            return node

    def ingest_remote_node(self, node: BraidDAGNode, *, device_epoch_seq: int | None = None) -> dict[str, Any]:
        if not isinstance(node, BraidDAGNode):
            raise TypeError("INVALID_BRAID_NODE_TYPE")
        if not isinstance(node.node_hash, str) or not HEX64_RE.fullmatch(node.node_hash):
            raise ValueError("INVALID_NODE_HASH")
        if not isinstance(node.hmac_sig, str) or not HEX64_RE.fullmatch(node.hmac_sig):
            raise PermissionError("BRAID_NODE_HMAC_FORGERY_DETECTED")
        expected_sig = hmac.new(self._hmac_key, node.node_hash.encode("utf-8"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(node.hmac_sig, expected_sig):
            raise PermissionError("BRAID_NODE_HMAC_FORGERY_DETECTED")

        eff_seq = node.device_epoch_seq if device_epoch_seq is None else device_epoch_seq
        if isinstance(eff_seq, bool) or not isinstance(eff_seq, int) or eff_seq < 1:
            raise ValueError("INVALID_DEVICE_EPOCH_SEQ")
        if (
            device_epoch_seq is not None
            and isinstance(node.device_epoch_seq, int)
            and not isinstance(node.device_epoch_seq, bool)
            and node.device_epoch_seq != eff_seq
        ):
            raise PermissionError("BRAID_DEVICE_EPOCH_SEQ_MISMATCH")
        if not isinstance(node.device_id, str) or not node.device_id.strip():
            raise ValueError("INVALID_DEVICE_ID")
        if not isinstance(node.epoch_merkle_root, str) or not HEX64_RE.fullmatch(node.epoch_merkle_root):
            raise ValueError("INVALID_EPOCH_MERKLE_ROOT")
        if not _is_nonneg_int(node.events_rolled_up):
            raise ValueError("INVALID_EVENTS_ROLLED_UP")
        if not _is_nonneg_int(node.timestamp_ns):
            raise ValueError("INVALID_TIMESTAMP_NS")
        if not isinstance(node.parent_hashes, tuple):
            raise ValueError("INVALID_PARENT_HASHES")
        for p in node.parent_hashes:
            if not isinstance(p, str) or not HEX64_RE.fullmatch(p):
                raise ValueError("INVALID_PARENT_HASH")

        sorted_parents = sorted(set(node.parent_hashes))
        expected_body = json.dumps(
            {
                "device_epoch_seq": eff_seq,
                "device_id": node.device_id,
                "epoch_merkle_root": node.epoch_merkle_root,
                "events_rolled_up": node.events_rolled_up,
                "parent_hashes": sorted_parents,
                "timestamp_ns": node.timestamp_ns,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        if not hmac.compare_digest(node.node_hash, hashlib.sha256(expected_body).hexdigest()):
            raise PermissionError("BRAID_NODE_HASH_PAYLOAD_MISMATCH")

        with self._lock:
            for p in sorted_parents:
                if p not in self.nodes:
                    raise ValueError(f"BRAID_MISSING_CAUSAL_ANCESTOR:{p}")

            # F35 Split-Brain / Equivocation Guard (unconditional for all nodes)
            key = (node.device_id, eff_seq)
            prev_hash = self._device_seq_seen.get(key)
            if prev_hash is not None and prev_hash != node.node_hash:
                raise PermissionError(f"F35_EQUIVOCATION_SPLIT_BRAIN_DETECTED:{node.device_id}:seq={eff_seq}")

            # Idempotent short-circuit: duplicate gossip of an already-accepted node must not burn sync quota
            if node.node_hash in self.nodes:
                return {
                    "accepted": True,
                    "duplicate": True,
                    "node_hash": node.node_hash,
                    "frontier_heads": self.frontier_heads(),
                }

            if len(self.nodes) >= self.MAX_DAG_NODES:
                raise ValueError("BRAID_MAX_DAG_NODES_EXCEEDED")

            pre_gate = self.quota_guard.can_sync_to_cloud(payload_bytes=256)
            if not pre_gate["cloud_sync_allowed"]:
                return {
                    "accepted": False,
                    "duplicate": False,
                    "node_hash": node.node_hash,
                    "frontier_heads": self.frontier_heads(),
                    "quota_state": pre_gate,
                }

            canonical_node = (
                node
                if node.parent_hashes == tuple(sorted_parents) and node.device_epoch_seq == eff_seq
                else BraidDAGNode(
                    node_hash=node.node_hash,
                    device_id=node.device_id,
                    parent_hashes=tuple(sorted_parents),
                    epoch_merkle_root=node.epoch_merkle_root,
                    events_rolled_up=node.events_rolled_up,
                    timestamp_ns=node.timestamp_ns,
                    hmac_sig=node.hmac_sig,
                    device_epoch_seq=eff_seq,
                )
            )
            self._device_seq_seen[key] = canonical_node.node_hash
            self.nodes[canonical_node.node_hash] = canonical_node
            sync_state = self.quota_guard.record_epoch_sync(payload_bytes=256)
            return {
                "accepted": True,
                "duplicate": False,
                "node_hash": canonical_node.node_hash,
                "frontier_heads": self.frontier_heads(),
                "quota_state": sync_state,
            }

    def causal_topological_order(self) -> list[BraidDAGNode]:
        """Deterministic causal topological ordering (Kahn's algorithm with hash tie-breaking)."""
        with self._lock:
            in_degree: dict[str, int] = {h: 0 for h in self.nodes}
            children: dict[str, list[str]] = {h: [] for h in self.nodes}
            for h, node in self.nodes.items():
                for p in node.parent_hashes:
                    in_degree[h] += 1
                    children[p].append(h)
            ready = sorted(h for h, deg in in_degree.items() if deg == 0)
            ordered: list[BraidDAGNode] = []
            while ready:
                curr = ready.pop(0)
                ordered.append(self.nodes[curr])
                for ch in sorted(children[curr]):
                    in_degree[ch] -= 1
                    if in_degree[ch] == 0:
                        ready.append(ch)
                        ready.sort()
            if len(ordered) != len(self.nodes):
                raise ValueError("BRAID_CAUSAL_CYCLE_DETECTED")
            return ordered
