"""
BYOC customer-VPC audit mirror and OMB M-25-22 sovereign storage adapter (dry-run).

Builds request plans only: method, HTTPS URL, retention headers and body digests for
- AWS S3 Object Lock (x-amz-object-lock-mode / x-amz-object-lock-retain-until-date)
- GCS bucket retention policy (retention enforced by the bucket, configured out of band)
- Azure immutable blob storage (x-ms-immutability-policy-until-date / -mode)

No Authorization header is computed and nothing is sent. Signing (SigV4, OAuth, SharedKey)
and transport belong to the caller's own SDK or HTTP client. Header names follow the
providers' public REST references; they were not exercised against live services here.
"""

from __future__ import annotations

import base64
import dataclasses
import email.utils
import hashlib
import json
import re
import time
import urllib.parse
from typing import Any

from extensions import require_enabled

_PACK = "extensions.cloud_shadow"

PROVIDERS: tuple[str, ...] = ("aws_s3_object_lock", "gcs_bucket_retention", "azure_immutable_blob")
AWS_LOCK_MODES: tuple[str, ...] = ("COMPLIANCE", "GOVERNANCE")
AZURE_API_VERSION = "2021-12-02"

_BUCKET_RE = re.compile(r"\A[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\Z")
_REGION_RE = re.compile(r"\A[a-z]{2}(?:-[a-z0-9]+)+-[0-9]\Z")
_AZURE_ACCOUNT_RE = re.compile(r"\A[a-z0-9]{3,24}\Z")
_AZURE_CONTAINER_RE = re.compile(r"\A[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){2,62}\Z")


@dataclasses.dataclass(frozen=True)
class SovereignStorageTarget:
    """Customer-owned storage target. `bucket` is the S3 bucket, GCS bucket or Azure container."""

    provider: str
    bucket: str
    region: str = ""
    account: str = ""
    retention_days: int = 2555
    lock_mode: str = "COMPLIANCE"


def validate_target(target: SovereignStorageTarget) -> list[str]:
    """Return a list of validation errors (empty when the target is well-formed)."""
    errors: list[str] = []
    if target.provider not in PROVIDERS:
        errors.append(f"unknown provider '{target.provider}' (expected one of {PROVIDERS})")
    if not 1 <= int(target.retention_days) <= 36500:
        errors.append("retention_days must be between 1 and 36500")
    if target.provider == "aws_s3_object_lock":
        if not _BUCKET_RE.fullmatch(target.bucket) or ".." in target.bucket:
            errors.append(f"invalid S3 bucket name '{target.bucket}'")
        if not _REGION_RE.fullmatch(target.region):
            errors.append(f"invalid AWS region '{target.region}'")
        if target.lock_mode not in AWS_LOCK_MODES:
            errors.append(f"lock_mode must be one of {AWS_LOCK_MODES}")
    elif target.provider == "gcs_bucket_retention":
        if not _BUCKET_RE.fullmatch(target.bucket) or ".." in target.bucket:
            errors.append(f"invalid GCS bucket name '{target.bucket}'")
    elif target.provider == "azure_immutable_blob":
        if not _AZURE_ACCOUNT_RE.fullmatch(target.account):
            errors.append(f"invalid Azure storage account '{target.account}'")
        if not _AZURE_CONTAINER_RE.fullmatch(target.bucket):
            errors.append(f"invalid Azure container name '{target.bucket}'")
        if target.lock_mode not in AWS_LOCK_MODES:
            errors.append(f"lock_mode must be one of {AWS_LOCK_MODES} (mapped to Locked/Unlocked)")
    return errors


def safe_object_key(object_key: str) -> str:
    """Validate an object key and return its percent-encoded form."""
    key = str(object_key)
    if not key or len(key.encode("utf-8")) > 1024:
        raise ValueError("object key must be 1..1024 bytes")
    if key.startswith("/") or "\\" in key:
        raise ValueError("object key must be relative and use '/' separators")
    if any(part in ("", ".", "..") for part in key.split("/")):
        raise ValueError("object key must not contain empty, '.' or '..' segments")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in key):
        raise ValueError("object key must not contain control characters")
    return urllib.parse.quote(key, safe="/-_.~")


def _digests(body: bytes) -> tuple[str, str]:
    sha_hex = hashlib.sha256(body).hexdigest()
    md5_b64 = base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode("ascii")
    return sha_hex, md5_b64


def build_put_request(
    target: SovereignStorageTarget, object_key: str, body: bytes, now_epoch: int
) -> dict[str, Any]:
    """Build an unsigned dry-run PUT plan with retention headers for the target provider."""
    require_enabled(_PACK)
    errors = validate_target(target)
    if errors:
        raise ValueError("; ".join(errors))
    key = safe_object_key(object_key)
    sha_hex, md5_b64 = _digests(body)
    retain_epoch = int(now_epoch) + int(target.retention_days) * 86400
    notes: list[str] = [
        "Dry-run plan: no Authorization header computed and no request sent.",
        "Sign with the provider SDK or its REST signing scheme before transport.",
    ]
    headers: dict[str, str] = {"Content-Length": str(len(body)), "Content-MD5": md5_b64}

    if target.provider == "aws_s3_object_lock":
        host = f"{target.bucket}.s3.{target.region}.amazonaws.com"
        url = f"https://{host}/{key}"
        headers.update(
            {
                "Host": host,
                "x-amz-content-sha256": sha_hex,
                "x-amz-object-lock-mode": target.lock_mode,
                "x-amz-object-lock-retain-until-date": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime(retain_epoch)
                ),
            }
        )
        notes.append("Requires a bucket created with Object Lock enabled.")
    elif target.provider == "gcs_bucket_retention":
        host = "storage.googleapis.com"
        url = f"https://{host}/{target.bucket}/{key}"
        headers["Host"] = host
        notes.append(
            f"Retention is enforced by the bucket retentionPolicy (>= {target.retention_days} days), "
            "configured and locked out of band; this request carries no per-object retention header."
        )
    else:
        host = f"{target.account}.blob.core.windows.net"
        url = f"https://{host}/{target.bucket}/{key}"
        headers.update(
            {
                "Host": host,
                "x-ms-version": AZURE_API_VERSION,
                "x-ms-blob-type": "BlockBlob",
                "x-ms-immutability-policy-until-date": email.utils.formatdate(retain_epoch, usegmt=True),
                "x-ms-immutability-policy-mode": "Locked" if target.lock_mode == "COMPLIANCE" else "Unlocked",
            }
        )
        notes.append("Requires a container with version-level immutability support enabled.")

    return {
        "dry_run": True,
        "signed": False,
        "provider": target.provider,
        "method": "PUT",
        "url": url,
        "headers": headers,
        "body_length": len(body),
        "body_sha256": sha_hex,
        "retain_until_epoch": retain_epoch,
        "notes": notes,
    }


def build_audit_mirror_batch(
    target: SovereignStorageTarget, events: list[dict[str, Any]], key_prefix: str, now_epoch: int
) -> dict[str, Any]:
    """Serialise audit events as canonical JSON Lines and plan one tamper-evident PUT for the batch."""
    require_enabled(_PACK)
    if not events:
        raise ValueError("events must not be empty")
    lines = [json.dumps(e, sort_keys=True, separators=(",", ":"), ensure_ascii=False) for e in events]
    body = ("\n".join(lines) + "\n").encode("utf-8")
    batch_sha = hashlib.sha256(body).hexdigest()
    prefix = key_prefix.strip("/")
    object_key = f"{prefix}/{int(now_epoch)}-{batch_sha[:16]}.jsonl" if prefix else f"{int(now_epoch)}-{batch_sha[:16]}.jsonl"
    plan = build_put_request(target, object_key, body, now_epoch)
    plan["events_count"] = len(events)
    return {"plan": plan, "body": body}


def build_portability_manifest(
    target: SovereignStorageTarget, objects: list[tuple[str, str]], generated_epoch: int
) -> dict[str, Any]:
    """Provider-neutral export manifest (OMB M-25-22 data portability): object keys and SHA-256 digests."""
    require_enabled(_PACK)
    entries = []
    for key, sha_hex in sorted(objects):
        safe_object_key(key)
        if not re.fullmatch(r"[0-9a-f]{64}", sha_hex):
            raise ValueError(f"invalid sha256 for '{key}'")
        entries.append({"key": key, "sha256": sha_hex})
    body = {
        "manifest_type": "NOMOS42_SOVEREIGN_PORTABILITY_MANIFEST",
        "provider": target.provider,
        "container": target.bucket,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(generated_epoch))),
        "objects": entries,
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["manifest_sha256"] = hashlib.sha256(canonical).hexdigest()
    return body
