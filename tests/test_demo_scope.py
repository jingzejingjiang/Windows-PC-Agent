"""Read-only demo limits still apply when the underlying policy is permissive."""
import copy
import json
import sys
import unittest
from collections import deque
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import server


class Demo(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        cfg = copy.deepcopy(server.cfg.DEFAULT_CONFIG)
        self.scope = {"mode": "project", "allowed_projects": [str(ROOT / "demo-orders")]}
        cfg["security"].update(default_policy="allow", require_approval=False,
                               tool_policy={}, access_scope=self.scope)
        self.enterContext(patch.object(server, "DEMO_MODE", True))
        self.enterContext(patch.object(server.cfg, "load", return_value=cfg))
        self.enterContext(patch.object(server.security, "audit_log"))
        self.enterContext(patch.object(server.security, "_call_timestamps", deque()))

    async def test_tool_ceiling_and_private_metadata(self):
        with patch.object(server._mcp_bridge, "list_external_tools") as discover:
            tools = await server.mcp.list_tools()
            discover.assert_not_called()
        self.assertEqual({t.name for t in tools}, {"read_file", "list_directory", "batch_read"})
        self.assertEqual(server._compute_health_snapshot(), {"status": "ok"})
        self.assertEqual(await server.mcp.list_resources(), [])
        self.assertIn("disabled", server.resource_memory())
        self.assertEqual(await server.mcp.list_prompts(), [])
        with self.assertRaises(ValueError):
            await server.mcp.get_prompt("agent_bootstrap")
        for tool in ("run_command", "write_file", "list_jobs", "other__read"):
            with self.assertRaisesRegex(server.ToolError, "disabled"):
                server._policy_preflight(tool, {})

    async def test_scoped_listing(self):
        async def listing(pattern):
            response = await server.mcp.call_tool(
                "list_directory", {"path": ".", "pattern": pattern, "recursive": True}
            )
            return response[0].text

        self.assertIn("订单汇总.csv", await listing("*.csv"))
        for pattern in ("..", "../*", "..\\*", "C:*"):
            self.assertTrue((await listing(pattern)).startswith("ERROR:"))
        with patch.object(server.security, "_is_reparse_point", return_value=True):
            self.assertNotIn("订单汇总.csv", await listing("*.csv"))

    async def test_batch_cannot_widen_access(self):
        response = await server.mcp.call_tool("batch_read", {"items": [
            {"tool": "read_file", "path": "订单汇总.csv"},
            {"tool": "read_file", "path": "../README.md"},
            {"tool": "read_file", "path": str(ROOT / "README.md")},
            {"tool": "list_jobs"},
        ]})
        rows = json.loads(response[0].text)
        self.assertEqual([r["ok"] for r in rows], [True, False, False, False])
        self.scope["mode"] = "full"
        with self.assertRaisesRegex(server.ToolError, "one project folder"):
            await server.mcp.call_tool("read_file", {"path": "订单汇总.csv"})


if __name__ == "__main__":
    unittest.main()
