"""Offline Quick Tunnel regression tests. No public address is created."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import quick_tunnel as qt


class QuickTunnelTests(unittest.TestCase):
    def test_supervised_mode_transport(self):
        import watchdog

        with (
            tempfile.TemporaryDirectory() as temp,
            patch.object(watchdog, "LOGS", Path(temp)),
            patch.object(watchdog, "log"),
            patch.object(watchdog, "SERVER_MEMORY_LIMIT_MB", 0),
            patch.object(watchdog, "read_runtime", return_value={"mode": "cloudflare"}),
            patch.object(watchdog, "_SPAWNED_PIDS", set()),
            patch.object(watchdog, "_cloudflared_bin", return_value="cloudflared"),
            patch.dict(os.environ, GEMINI_AGENT_TOKEN="test"),
            patch.object(watchdog.subprocess, "Popen") as spawn,
        ):
            def capture(args, **kwargs):
                kwargs["stdout"].close()
                kwargs["stderr"].close()
                return spawn.return_value

            spawn.side_effect = capture
            watchdog.spawn_server(45678)
            self.assertEqual(spawn.call_args.kwargs["env"]["PC_AGENT_QUICK_TUNNEL"], "1")
            watchdog.spawn_tunnel("cloudflare", 45678, 45678)
            self.assertNotIn("GEMINI_AGENT_TOKEN", spawn.call_args.kwargs["env"])
            self.assertEqual(spawn.call_args.args[0][-1], "http://127.0.0.1:45678")

    def test_rejects_broad_scope(self):
        with tempfile.TemporaryDirectory() as folder:
            for invalid in (qt.ROOT, qt.ROOT.parent, Path.home()):
                with self.assertRaises(ValueError):
                    qt.prepare(invalid, Path(folder), 45678)

    def test_rejects_foreign_host(self):
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "tunnel.log"
            with patch.object(qt.http.client, "HTTPSConnection") as connect:
                for invalid in ("abc.trycloudflare.com.example", "abc.trycloudflare.com@host",
                                "abc.trycloudflare.com/redirect", "trycloudflare.com"):
                    log.write_text(f"https://{invalid}\n")
                    self.assertIsNone(qt.verify_remote(log))
                connect.assert_not_called()

    @unittest.skipUnless(sys.platform == "win32", "Windows job management")
    def test_isolated_session(self):
        prepare = qt.prepare
        procs = []

        def install_fake_tunnel(folder, runtime, port):
            prepare(folder, runtime, port)
            self.assertFalse((runtime / "secret-token.txt").exists())
            self.assertFalse((runtime / "mcp_servers.json").exists())
            self.port = port
            # sys.executable launches this local script in place of cloudflared.
            (runtime / "tunnel").write_text(
                "import sys, time, os\n"
                "assert 'GEMINI_AGENT_TOKEN' not in os.environ\n"
                f"assert sys.argv[-1] == 'http://127.0.0.1:{port}'\n"
                "print(' | https://example.trycloudflare.com | ', flush=True)\n"
                "time.sleep(90)\n"
            )

        def local(*args, **kwargs):
            return http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)

        def check(url, token, children):
            procs.extend(children)
            self.assertEqual(url, "https://example.trycloudflare.com/mcp")
            self.assertNotIn(token, url)
            files = ["订单汇总.csv", "缺图清单.csv", "补货清单.csv"]
            req = [{"tool": "read_file", "path": f} for f in files]
            req.append({"tool": "read_file", "path": str(qt.ROOT / "README.md")})
            data = qt.rpc(local(), token, "tools/call", {"name": "batch_read", "arguments": {"items": req}})
            rows = json.loads(data["content"][0]["text"])
            self.assertEqual([row["ok"] for row in rows], [True, True, True, False])
            self.assertIn("1280,86420", rows[0]["text"])
            self.assertEqual(len(rows[1]["text"].strip().splitlines()), 4)
            self.assertEqual(len(rows[2]["text"].strip().splitlines()), 8)
            self.assertIn("S012.png", rows[1]["text"])
            result = qt.rpc(local(), token, "tools/call", {"name": "run_command", "arguments": {"command": "echo blocked"}})
            self.assertTrue(result["isError"])

        with patch.object(qt, "prepare", install_fake_tunnel), patch.object(qt.http.client, "HTTPSConnection", local):
            qt.run_session(qt.DEMO, sys.executable, check)
        self.assertEqual(len(procs), 2)
        self.assertTrue(all(p.poll() is not None for p in procs))
        with self.assertRaises(OSError):
            local().connect()


if __name__ == "__main__":
    unittest.main(verbosity=2)
