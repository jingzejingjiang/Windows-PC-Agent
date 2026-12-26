"""Local regression checks. No external servers, user files or desktop input."""
import asyncio
import copy
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import server
from tools import mcp_bridge as bridge


class Reads(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.cfg = copy.deepcopy(server.cfg.DEFAULT_CONFIG)
        self.cfg["security"].update(default_policy="allow", require_approval=False,
            access_scope={"mode": "project", "allowed_projects": [str(ROOT)]})
        self.enterContext(patch.object(server.cfg, "load", return_value=self.cfg))
        self.log = self.enterContext(patch.object(server.security, "audit_log"))
        self.enterContext(patch.object(server.security, "_call_timestamps",
                                      type(server.security._call_timestamps)()))
        self.item = {"tool": "read_file", "path": str(ROOT / "VERSION")}

    async def call(self, items):
        response = await server.mcp.call_tool("batch_read", {"items": items})
        return json.loads(response[0].text)

    async def test_order_and_policy(self):
        self.cfg["security"]["tool_policy"] = {"list_directory": "deny"}
        items = [self.item, {"tool":"list_directory","path":str(ROOT)},
                 {"tool":"read_file","path":str(ROOT / "secret-token.txt")}, self.item]
        rows = await self.call(items)
        self.assertEqual([r["ok"] for r in rows], [True, False, False, True])
        self.assertEqual([r["index"] for r in rows], list(range(4)))
        self.assertIn("deny", rows[1]["error"])
        self.assertIn("error", rows[2])
        self.assertEqual(sum(c.args[0]=="batch_read" for c in self.log.call_args_list),4)

    async def test_no_writes_or_recursion(self):
        for items in ([], [self.item]*33, [{"tool":"write_file"}],
                      [{"tool":"batch_read"}], [dict(self.item, extra=True)]):
            with self.assertRaises(server.ToolError):
                await self.call(items)

    async def test_item_rate_limit(self):
        self.cfg["security"]["rate_limit"] = {"per_minute": 2}
        rows = await self.call([self.item] * 4)
        self.assertEqual(sum(r["ok"] for r in rows), 1)

    async def test_parallel_bound(self):
        active = peak = 0
        async def inner(*args, **kwargs):
            nonlocal active, peak
            active += 1
            peak = max(active, peak)
            await asyncio.sleep(.005)
            active -= 1
            return []
        with patch.object(server.mcp, "call_tool", side_effect=inner):
            batch = server.mcp._tool_manager.get_tool("batch_read")
            await batch.fn([self.item] * 32)
        self.assertEqual(peak, 4)


class Transport(unittest.IsolatedAsyncioTestCase):
    async def test_real_keepalive_with_isolated_sessions(self):
        peers = []
        requests = []

        async def serve(reader, writer):
            peers.append(writer.get_extra_info("peername"))
            try:
                while True:
                    hdr = await reader.readuntil(b"\r\n\r\n")
                    fields = dict(line.split(b": ",1) for line in hdr.lower().split(b"\r\n")[1:] if line)
                    msg = json.loads(await reader.readexactly(int(fields[b"content-length"])))
                    method = msg["method"]
                    requests.append((method, b"cookie" in fields))
                    result = {"tools":[]}
                    if method == "initialize":
                        result = {"protocolVersion":msg["params"]["protocolVersion"],
                                  "capabilities":{"tools":{}}, "serverInfo":{"name":"stub","version":"1"}}
                    payload = (json.dumps({"jsonrpc":"2.0","id":msg["id"],"result":result}).encode()
                               if "id" in msg else b"")
                    status = b"200 OK" if payload else b"202 Accepted"
                    writer.write(b"HTTP/1.1 "+status+b"\r\nContent-Type: application/json\r\n"
                                 b"Set-Cookie: fixture=ok\r\nContent-Length: "+
                                 str(len(payload)).encode()+b"\r\n\r\n"+payload)
                    await writer.drain()
            except (asyncio.IncompleteReadError, ConnectionError):
                pass
            finally:
                writer.close()

        async with await asyncio.start_server(serve, "127.0.0.1", 0) as listener:
            cfg = {"transport":"http","id":"fixture",
                   "url":f"http://127.0.0.1:{listener.sockets[0].getsockname()[1]}/mcp"}
            async with bridge.http_pool():
                for _ in range(3):
                    self.assertEqual(await bridge.discover_server_tools(cfg, timeout=3), [])
                self.assertEqual(len(peers), 1)
                self.assertEqual([v for k,v in requests if k=="initialize"], [False]*3)
                cfg["headers"] = {"X-Fixture":"changed"}
                await bridge.discover_server_tools(cfg, timeout=3)
                self.assertEqual(len(peers), 2)
            self.assertNotIn(asyncio.get_running_loop(), bridge._http_pools)


if __name__ == "__main__":
    unittest.main()
