"""Wave-19 tests: multi-variant brand icon library, destination variant mapping, IEND/symlink hardening.
Conformity: NOT CLAIMED. Exercises deterministic local repository artifacts without external store claims."""

from __future__ import annotations

import hashlib, json, os, stat, struct, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from platforms.browser_extension import build_manifests as mv3  # noqa: E402
from scripts import build_companion_store_assets as assets  # noqa: E402
from scripts import build_macos_app_bundle as mac_bundle  # noqa: E402

inferred_anger_or_yelling: bool = False


def _px(data: bytes) -> tuple[bytes, bytes]:
    return assets.decode_png_pixels(data)


def _without_iend(data: bytes) -> bytes:
    assert data.endswith(b"\x00\x00\x00\x00IEND\xaeB`\x82")
    return data[:-12]


class TestWave19BrandIconVariants(unittest.TestCase):
    def test_01_all_5_master_variants_exist_regular_1024_filter0_and_match_manifest(self) -> None:
        manifest_path = ROOT / "platforms/brand_assets/icon_variants.json"
        meta = os.lstat(manifest_path)
        self.assertTrue(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1)
        doc = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(doc["conformity"], "NOT CLAIMED")
        self.assertEqual(sorted(doc["variants"]), sorted(assets.ICON_VARIANTS))
        for name, rel in assets.ICON_VARIANTS.items():
            p = ROOT / rel
            st = os.lstat(p)
            self.assertTrue(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, rel)
            blob = p.read_bytes()
            self.assertEqual(doc["variants"][name]["file"], p.name)
            self.assertEqual(doc["variants"][name]["sha256"], hashlib.sha256(blob).hexdigest(), name)
            ihdr, raw = _px(blob)
            w, h, depth, ctype, comp, flt, inter = struct.unpack(">IIBBBBB", ihdr)
            self.assertEqual((w, h, depth, ctype, comp, flt, inter), (1024, 1024, 8, 6, 0, 0, 0), name)
            self.assertTrue(all(raw[y * (1 + 4096)] == 0 for y in range(1024)), name)

    def test_02_unknown_variant_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "UNKNOWN_ICON_VARIANT:nope"):
            assets.render_rgba_icon_png(32, ROOT, variant="nope")
        with self.assertRaisesRegex(ValueError, "UNKNOWN_ICON_VARIANT:nope"):
            assets.render_shield_png(32, ROOT, variant="nope")

    def test_03_decode_png_pixels_rejects_missing_iend_and_trailing_bytes(self) -> None:
        sample = assets.render_rgba_icon_png(16, ROOT, variant="mark_full")
        self.assertRaisesRegex(ValueError, "PNG_IEND_OR_TRAILING_DATA_INVALID", assets.decode_png_pixels, _without_iend(sample))
        self.assertRaisesRegex(ValueError, "PNG_IEND_OR_TRAILING_DATA_INVALID", assets.decode_png_pixels, sample + b"\x00")
        bad_len_iend = assets._png_chunk(b"IEND", b"x")
        self.assertRaisesRegex(ValueError, "PNG_IEND_OR_TRAILING_DATA_INVALID", assets.decode_png_pixels, _without_iend(sample) + bad_len_iend)
        ihdr_chunk = sample[8:33]
        dup_ihdr = sample[:33] + ihdr_chunk + sample[33:]
        self.assertRaisesRegex(ValueError, "PNG_IHDR_INVALID_OR_DUPLICATE", assets.decode_png_pixels, dup_ihdr)
        ooo_ihdr = sample[:8] + assets._png_chunk(b"tEXt", b"k\x00v") + sample[8:]
        self.assertRaisesRegex(ValueError, "PNG_IHDR_INVALID_OR_DUPLICATE", assets.decode_png_pixels, ooo_ihdr)

    def test_04_direct_render_calls_reject_symlinked_root(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w19_sym_") as tmp:
            sym = Path(tmp) / "root_link"
            try:
                os.symlink(ROOT, sym)
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            self.assertRaisesRegex(ValueError, "SYMLINK_ROOT_REJECTED", assets.render_rgba_icon_png, 32, sym, "dark_squircle")
            self.assertRaisesRegex(ValueError, "SYMLINK_ROOT_REJECTED", assets.render_shield_png, 32, sym, "light_squircle")

    def test_05_ensure_extension_icons_refuses_symlink_dir_and_writes_mark_full(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w19_mv3_") as tmp:
            ws = Path(tmp)
            target_dir = ws / "elsewhere"
            target_dir.mkdir()
            try:
                os.symlink(target_dir, ws / "icons")
            except OSError as exc:
                self.skipTest(f"symlinks unavailable: {exc}")
            self.assertRaisesRegex(ValueError, "NON_DIRECTORY_ICONS_DIR_REJECTED", mv3.ensure_extension_icons, ws)
            os.unlink(ws / "icons")
            mapping = mv3.ensure_extension_icons(ws)
            self.assertEqual(sorted(mapping), ["128", "16", "32", "48"])
            for sz_str, rel in mapping.items():
                p = ws / rel
                st = os.lstat(p)
                self.assertTrue(stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
                self.assertEqual(_px(p.read_bytes()), _px(assets.render_rgba_icon_png(int(sz_str), ROOT, variant="mark_full")))

    def test_06_committed_destination_icons_match_assigned_variants(self) -> None:
        rgba_map = [
            ("platforms/vscode_extension/icon.png", 128, "dark_squircle"),
            ("platforms/raycast_extension/icon.png", 512, "dark_squircle"),
            ("platforms/raycast_extension/assets/icon.png", 512, "dark_squircle"),
            ("platforms/raycast_extension/assets/command-icon.png", 512, "dark_squircle"),
            ("platforms/codex_plugin/assets/logo.png", 1024, "dark_squircle"),
            ("platforms/codex_plugin/assets/icon-composer.png", 128, "light_squircle"),
            ("platforms/codex_plugin/assets/icon-composer-dark.png", 128, "dark_squircle"),
            ("platforms/browser_extension/icons/icon16.png", 16, "mark_full"),
            ("platforms/browser_extension/icons/icon32.png", 32, "mark_full"),
            ("platforms/browser_extension/icons/icon48.png", 48, "mark_full"),
            ("platforms/browser_extension/icons/icon128.png", 128, "mark_full"),
            ("apps/desktop_shell/src-tauri/icons/32x32.png", 32, "mark_full"),
            ("apps/desktop_shell/src-tauri/icons/icon.png", 128, "default"),
            ("apps/desktop_shell/src-tauri/icons/128x128@2x.png", 256, "default"),
        ]
        for rel, sz, variant in rgba_map:
            with self.subTest(rel=rel, variant=variant):
                self.assertEqual(_px((ROOT / rel).read_bytes()), _px(assets.render_rgba_icon_png(sz, ROOT, variant=variant)))

        rgb_map = [
            ("apps/verification/ios_companion/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png", 1024),
            ("apps/verification/watchos/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png", 1024),
            ("apps/verification/wearos/src/main/res/mipmap-mdpi/ic_launcher.png", 48),
            ("apps/verification/wearos/src/main/res/mipmap-hdpi/ic_launcher.png", 72),
            ("apps/verification/wearos/src/main/res/mipmap-xhdpi/ic_launcher.png", 96),
            ("apps/verification/wearos/src/main/res/mipmap-xxhdpi/ic_launcher.png", 144),
            ("apps/verification/wearos/src/main/res/mipmap-xxxhdpi/ic_launcher.png", 192),
        ]
        for rel, sz in rgb_map:
            with self.subTest(rel=rel, variant="dark_squircle"):
                blob = (ROOT / rel).read_bytes()
                self.assertEqual(_px(blob), _px(assets.render_shield_png(sz, ROOT, variant="dark_squircle")))
                w, h, depth, ctype, *_ = struct.unpack(">IIBBBBB", _px(blob)[0])
                self.assertEqual((w, h, depth, ctype), (sz, sz, 8, 2))
        self.assertTrue(hasattr(mac_bundle, "PNG_MAGIC"))


if __name__ == "__main__":
    unittest.main()
