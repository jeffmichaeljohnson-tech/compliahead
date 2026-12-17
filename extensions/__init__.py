"""
Nomos-42 Tier-B extension packs (default-disabled, zero core coupling).

- ENABLED_BY_DEFAULT = False. Every pack exposes ENABLED = False in its __init__.py.
- A pack is enabled only for the current process, by the Owner, through
  extensions.registry.ExtensionRegistry.activate_pack() with Owner-pinned SHA-256 digests
  verified by engine.HardenedExtensionGuard.
- Importing any module here does not modify sys.path, mutate os.environ, start threads or
  processes, or open sockets. Optional third-party SDKs are imported lazily inside functions.
- nomos-core never imports this package (RF-APP-01).
"""

from __future__ import annotations

import importlib

ENABLED_BY_DEFAULT: bool = False

PACK_NAMES: tuple[str, ...] = (
    "cloud_shadow",
    "creative_and_oem",
    "enterprise_mesh_and_vendors",
    "wearables_and_optical",
    "ecosystem_adapters",
)


def require_enabled(package_name: str) -> None:
    """Raise PermissionError unless the named pack has been activated by the Owner."""
    mod = importlib.import_module(package_name)
    if getattr(mod, "ENABLED", False) is not True:
        raise PermissionError(
            f"EXTENSION_DISABLED: {package_name} is disabled by default; "
            "activate via ExtensionRegistry.activate_pack() with Owner-pinned SHA-256 digests"
        )
