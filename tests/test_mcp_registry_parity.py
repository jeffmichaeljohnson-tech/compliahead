"""D2 parity checks across root smithery.yaml, platforms/mcp_registry/{smithery.yaml,server.json}, and live MCP initialize."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from mcp.nomos_mcp_server import handle_jsonrpc_request  # noqa: E402

EXPECTED_ARGS = ["-I", "-m", "compliahead_mcp.compliahead_mcp_server"]
EXPECTED_SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"


def _brand_version() -> str:
    return json.loads((ROOT / "governance/brand_tokens.json").read_text(encoding="utf-8"))["version"]


def _root_smithery_description(text: str) -> str:
    m = re.search(r'^description:\s*"([^"]+)"\s*$', text, re.M)
    assert m is not None, "root smithery.yaml missing description"
    return m.group(1)


class TestMcpRegistryParity(unittest.TestCase):
    def test_smithery_yaml_parity_with_root_and_module_args(self) -> None:
        root_text = (ROOT / "smithery.yaml").read_text(encoding="utf-8")
        reg_text = (ROOT / "platforms/mcp_registry/smithery.yaml").read_text(encoding="utf-8")
        ver = _brand_version()
        self.assertIn(f'version: "{ver}"\n', root_text)
        self.assertIn(f'version: "{ver}"\n', reg_text)
        desc = _root_smithery_description(root_text)
        self.assertIn("Conformity: NOT CLAIMED.", desc)
        self.assertIn(f'description: "{desc}"\n', reg_text)
        self.assertEqual(reg_text.count('- "-I"\n'), 2)
        self.assertEqual(reg_text.count('- "-m"\n'), 2)
        self.assertEqual(reg_text.count('- "compliahead_mcp.compliahead_mcp_server"\n'), 2)
        self.assertNotIn("mcp/compliahead_mcp_server.py", reg_text)
        self.assertIn("streamable-http:", reg_text)
        self.assertIn("oauth:", reg_text)
        self.assertIn("pkce: true", reg_text)

    def test_server_json_parity_with_root_and_live_mcp_capabilities(self) -> None:
        root_text = (ROOT / "smithery.yaml").read_text(encoding="utf-8")
        desc = _root_smithery_description(root_text)
        ver = _brand_version()
        srv = json.loads((ROOT / "platforms/mcp_registry/server.json").read_text(encoding="utf-8"))
        self.assertEqual(srv["version"], ver)
        self.assertEqual(srv["packages"][0]["version"], ver)
        self.assertEqual(srv["$schema"], EXPECTED_SCHEMA)
        self.assertEqual(srv["description"], desc)
        self.assertIn("Conformity: NOT CLAIMED.", srv["description"])
        self.assertEqual(srv["transports"][0]["type"], "stdio")
        self.assertEqual(srv["transports"][0]["args"], EXPECTED_ARGS)
        self.assertEqual(srv["capabilities"], {"tools": True})
        self.assertNotIn("resources", srv["capabilities"])

        resp = handle_jsonrpc_request(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            workspace_root=ROOT,
        )
        assert resp is not None
        live_caps = resp["result"]["capabilities"]
        self.assertIn("tools", live_caps)
        self.assertNotIn("resources", live_caps)
        self.assertEqual(set(srv["capabilities"]), set(live_caps))


if __name__ == "__main__":
    unittest.main()
