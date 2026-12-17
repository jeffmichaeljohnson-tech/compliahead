"""
Cloud Shadow pack: BYOC customer-VPC audit mirror and OMB M-25-22 sovereign storage adapter.
Builds unsigned dry-run HTTPS request plans for AWS S3 Object Lock, GCS bucket retention and
Azure immutable blob storage. No SDK dependency and no network I/O.
"""

from __future__ import annotations

ENABLED: bool = False
PACK_ID: str = "cloud_shadow"
DESCRIPTION: str = "BYOC VPC audit-mirror and sovereign WORM storage request builder (dry-run, unsigned)"
