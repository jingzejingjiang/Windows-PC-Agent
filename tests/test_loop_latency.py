"""Check lock and thread boundaries without timing assumptions or network I/O."""
import asyncio
import ctypes
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import process_supervisor as ps
import server
from tools import mcp_bridge


class Requests(unittest.IsolatedAsyncioTestCase):
    async def test_snapshot_while_metadata_write_is_blocked(self):
        sup = ps.ProcessSupervisor(logs_dir=Path("unused"))
        job = ps._ManagedJob(job_id="sample", label="", command="", shell="cmd",
                             cwd=".", argv=[], env={}, hard_timeout=5, log_path=Path("unused.log"))
        sup._jobs[job.job_id] = job
        job.status = "succeeded"
        job.done_event.set()
        sup._record_chunk(job, None, "sample", is_stderr=False)
        started, release = threading.Event(), threading.Event()

        def save(_):
            started.set()
            return release.wait(10)

        sup._load_jobs_unlocked = Mock(return_value=[])
        sup._save_jobs_unlocked = save
        writer = threading.Thread(target=sup._upsert_job_meta, args=(job.meta_dict(),))
        writer.start()
        try:
            self.assertTrue(await asyncio.to_thread(started.wait, 5))
            self.assertTrue(sup._lock.acquire(blocking=False))
            sup._lock.release()
            caller = threading.get_ident()

            def redact(text):
                self.assertNotEqual(threading.get_ident(), caller)
                return text.replace("sample", "masked")

            with patch.object(ps.security, "sanitize_output", side_effect=redact) as clean:
                snapshot = await sup.wait_job_async(job.job_id)
            self.assertEqual(snapshot["stdout"], "masked")
            self.assertEqual(snapshot["output_tail"], "masked")
            self.assertEqual(clean.call_count, 2)
            self.assertTrue(writer.is_alive())
        finally:
            release.set()
            writer.join(timeout=5)
        self.assertFalse(writer.is_alive())

    async def test_persisted_lookup_off_loop(self):
        sup = ps.ProcessSupervisor(logs_dir=Path("unused"))
        caller = threading.get_ident()
        with patch.object(sup, "get_job_detail", side_effect=lambda _: threading.get_ident()):
            self.assertNotEqual(await sup.wait_job_async("missing"), caller)

    async def test_redacted_completion_log_off_loop(self):
        caller, lines = threading.get_ident(), []

        async def reply(scope, receive, send):
            await send({"type": "http.response.start", "status": 200})

        async def ignore(message):
            pass

        def log(line):
            self.assertNotEqual(threading.get_ident(), caller)
            lines.append(line)

        app = server.MCPRequestObservabilityMiddleware(reply, token="sample", log_fn=log)
        with patch.object(server.security, "sanitize_output", side_effect=lambda text: text) as clean:
            await app(dict(type="http", method="POST", path="/sample/mcp", headers=[]), None, ignore)
        clean.assert_called_once()
        self.assertEqual(len(lines), 1)
        self.assertIn("/<redacted>/mcp -> 200", lines[0])
        self.assertNotIn("sample", lines[0])

    async def test_bridge_rechecks_enabled_before_dispatch(self):
        caller = threading.get_ident()
        configs = iter([[{"id": "ext", "enabled": True}], [{"id": "ext"}]])

        def load():
            self.assertNotEqual(threading.get_ident(), caller)
            return next(configs)

        with patch.object(mcp_bridge, "load_servers", side_effect=load):
            with self.assertRaisesRegex(ValueError, "not enabled"):
                await mcp_bridge.call_external_tool("ext__test", {})


@unittest.skipUnless(sys.platform == "win32", "Windows scheduler")
class Priority(unittest.TestCase):
    def test_only_adjust_default_thread_in_below_normal_process(self):
        kernel = ctypes.WinDLL("kernel32")
        process, thread = ctypes.c_void_p(-1), ctypes.c_void_p(-2)
        old_class = kernel.GetPriorityClass(process)
        old_priority = kernel.GetThreadPriority(thread)
        self.addCleanup(kernel.SetPriorityClass, process, old_class)
        self.addCleanup(kernel.SetThreadPriority, thread, old_priority)
        for priority, start, expected in (
            (subprocess.NORMAL_PRIORITY_CLASS, 0, 0),
            (subprocess.BELOW_NORMAL_PRIORITY_CLASS, -1, -1),
            (subprocess.BELOW_NORMAL_PRIORITY_CLASS, 0, 2),
        ):
            self.assertTrue(kernel.SetPriorityClass(process, priority))
            self.assertTrue(kernel.SetThreadPriority(thread, start))
            server._normalize_http_thread_priority()
            server._normalize_http_thread_priority()
            self.assertEqual(kernel.GetPriorityClass(process), priority)
            self.assertEqual(kernel.GetThreadPriority(thread), expected)
            observed = []
            worker = threading.Thread(target=lambda: observed.append(kernel.GetThreadPriority(thread)))
            worker.start()
            worker.join()
            self.assertEqual(observed, [0])


if __name__ == "__main__":
    unittest.main()
