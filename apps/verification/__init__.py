"""Nomos-42 Phase 5 Pillar 3: Multi-Modal Desktop, Mobile & Wrist Human Verification Suite."""

from apps.verification.biometric_quorum_engine import (
    QuorumVerificationContract,
    generate_multimodal_challenge,
    pearson_correlation,
    verify_multimodal_human_quorum,
    verify_multimodal_human_quorum_typed,
    verify_physical_gesture_liveness,
    verify_spoken_intent_lipsync,
    verify_visual_screen_chroma_liveness,
)
from apps.verification.loopback_http_guard import (
    LoopbackGuardVerdict,
    LoopbackHttpSecurityGuard,
)
from apps.verification.portal_server import (
    MultiModalVerificationPortal,
    cli_launch_multimodal_portal,
    create_portal_http_server,
)
from apps.verification.qr_and_wallet_pass import (
    encode_iso18004_qr_matrix,
    generate_compliance_wallet_pass,
    render_qr_svg,
    rs_encode_codewords,
)
from apps.verification.webauthn_crypto import (
    GuardianKeyStore,
    WebAuthnAssertionContract,
    b64url_decode,
    b64url_encode,
    cose_p256_to_spki_pem,
    decode_cbor,
    encode_cbor,
    parse_authenticator_data,
    raw_p1363_to_der_signature,
    reject_virtual_authenticator,
    verify_ecdsa_p256_sha256_openssl,
    verify_webauthn_es256_assertion,
    verify_webauthn_es256_assertion_typed,
)

__all__ = [
    "GuardianKeyStore",
    "LoopbackGuardVerdict",
    "LoopbackHttpSecurityGuard",
    "MultiModalVerificationPortal",
    "QuorumVerificationContract",
    "WebAuthnAssertionContract",
    "b64url_decode",
    "b64url_encode",
    "cli_launch_multimodal_portal",
    "cose_p256_to_spki_pem",
    "create_portal_http_server",
    "decode_cbor",
    "encode_cbor",
    "encode_iso18004_qr_matrix",
    "generate_compliance_wallet_pass",
    "generate_multimodal_challenge",
    "parse_authenticator_data",
    "pearson_correlation",
    "raw_p1363_to_der_signature",
    "reject_virtual_authenticator",
    "render_qr_svg",
    "rs_encode_codewords",
    "verify_ecdsa_p256_sha256_openssl",
    "verify_multimodal_human_quorum",
    "verify_multimodal_human_quorum_typed",
    "verify_physical_gesture_liveness",
    "verify_spoken_intent_lipsync",
    "verify_visual_screen_chroma_liveness",
    "verify_webauthn_es256_assertion",
    "verify_webauthn_es256_assertion_typed",
]
