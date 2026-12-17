"""
CompliAhead / Nomos-42 Sovereign Cloud Control Plane (`cloud/`):
- Braid-Merkle DAG-CRDT Multi-Node Sync (`F35`, `F38`)
- $0.00/mo Free-Tier `BudgetQuotaGuard` with 99.98% Batch Merkle Rollup & 80% Soft-Cap Tripwire (`F55`)
- Anti-Self-DoS Token-Bucket Vendor Compliance API Ingestor (`F36`)
- Tier B Zero-Knowledge Cloud-to-Local E2EE Bridge (`cloud/zk_crypto.py`, `cloud/zk_local_bridge.py`)
"""

from __future__ import annotations

from cloud.zk_crypto import (
    EphemeralP256KeyPair,
    aes256_ctr_crypt,
    aes256_encrypt_block,
    extract_verified_p256_spki_der,
    generate_p256_ephemeral_keypair,
    hkdf_sha256,
)
from cloud.zk_local_bridge import (
    ZeroKnowledgeBlindRelay,
    build_local_zk_attestation,
    build_pairing_deep_link,
    derive_ecdh_shared_key,
    open_zk_attestation_envelope,
    seal_zk_attestation_envelope,
    verify_zero_source_code_leakage,
)

__all__ = [
    "EphemeralP256KeyPair",
    "ZeroKnowledgeBlindRelay",
    "aes256_ctr_crypt",
    "aes256_encrypt_block",
    "build_local_zk_attestation",
    "build_pairing_deep_link",
    "derive_ecdh_shared_key",
    "extract_verified_p256_spki_der",
    "generate_p256_ephemeral_keypair",
    "hkdf_sha256",
    "open_zk_attestation_envelope",
    "seal_zk_attestation_envelope",
    "verify_zero_source_code_leakage",
]
