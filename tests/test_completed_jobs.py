"""Regression tests for bounded in-memory results. No commands or files created."""
import asyncio
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import process_supervisor as ps


class CompletedJobs(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.sup = ps.ProcessSupervisor(logs_dir=Path("."), history_limit=10)
        self.sup._upsert_job_meta = Mock()

    def job(self, name):
        job = ps._ManagedJob(job_id=name, label=name, command="echo", shell="cmd",
                             cwd=".", argv=["echo"], env={"KEY": "test"},
                             hard_timeout=5, log_path=Path("unused.log"))
        self.sup._jobs[name] = job
        return job

    async def test_waiter_survives_eviction_and_running_job_is_preserved(self):
        live = self.job("live")
        live.status = "running"
        first = self.job("first")
        waiter = asyncio.create_task(self.sup.wait_job_async("first", timeout=1))
        await asyncio.sleep(0)
        for i in range(31):
            j = first if not i else self.job(str(i))
            self.sup._record_chunk(j, None, str(i), is_stderr=False)
            j.status = "succeeded"
            self.sup._finish_job(j)
        self.assertEqual((await waiter)["stdout"], "0")
        self.assertEqual(len(self.sup._jobs), 11)
        self.assertIs(self.sup._jobs["live"], live)
        self.assertNotIn("first", self.sup._jobs)
        self.assertFalse(j.env)
        self.assertFalse(j.argv)
        self.assertEqual(self.sup.wait_job_sync("30", timeout=0)["stdout"], "30")

    async def test_failed_persistence_still_wakes_waiters(self):
        j = self.job("error")
        j.status = "failed"
        self.sup._upsert_job_meta.side_effect = OSError("write failed")
        with self.assertRaises(OSError):
            self.sup._finish_job(j)
        self.assertTrue(j.done_event.is_set())

    async def test_cancel_persisted_completed_job_never_targets_reused_pid(self):
        self.sup._load_jobs_unlocked = Mock(return_value=[
            {"id": "old", "status": "succeeded", "pid": 123}
        ])
        with patch.object(ps, "terminate_process_tree") as terminate:
            self.assertTrue(self.sup.cancel_job("old")[0])
            terminate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
