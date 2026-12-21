"""Exercise command classification without invoking an editor or publishing."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from bootstrap.publish_command_detector import detect_publishing_command


class EditorPublishTests(unittest.TestCase):
    def test_publish(self):
        for line in (
            "vsce publish", "ovsx publish extension.vsix",
            "npx --yes @vscode/vsce@latest publish --packagePath x.vsix",
            "npx ovsx@0.10.0 publish", "npm exec -- @vscode/vsce publish",
            "pnpm dlx ovsx publish", "yarn exec vsce publish", "bunx vsce publish",
            "npx -p @vscode/vsce vsce publish", "npm exec --package ovsx -- ovsx publish",
            "env CI=1 ./node_modules/.bin/vsce publish",
            "sh -c 'ovsx publish'", "echo preparing && vsce publish",
            "ovsx --registryUrl https://example.invalid publish",
            "VSCE.CMD publish", "ovsx.exe publish",
        ):
            with self.subTest(line=line):
                self.assertEqual(detect_publishing_command(line), (True, "editor_marketplaces"))

    def test_non_publishing(self):
        for line in (
            "echo vsce publish", "vsce package -o publish", "vsce ls",
            "vsce publish --help", "ovsx get publish", "npx ovsx search publish",
            "vsce help publish", "my-vsce publish", "ovsx --registryUrl publish",
        ):
            with self.subTest(line=line):
                self.assertEqual(detect_publishing_command(line), (False, ""))

    def test_mixed_upload_keeps_destination_check(self):
        self.assertEqual(detect_publishing_command("vsce publish && yt-upload clip.mp4"),
                         (True, "social_video_platforms"))
