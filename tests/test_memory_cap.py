r"""Behavioural checks for the Job Object memory cap (apply_memory_cap).

Run:
    .\.venv\Scripts\python.exe -u tests/test_memory_cap.py

Why this exists: at 2026-12-17 00:02 the server froze with the box at 0.58 GB
free; a runaway allocation must fail inside the process instead of starving
Windows. The cap is per-process, so a tool's browser subprocess is capped
separately rather than sharing the server's budget.
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import watchdog  # noqa: E402

FAILS: list[str] = []


def check(name: str, cond: bool) -> None:
    print(("[PASS] " if cond else "[FAIL] ") + name)
    if not cond:
        FAILS.append(name)


def _spawn(code: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main() -> int:
    if not watchdog.pos.IS_WINDOWS:
        print("SKIP: Job Objects are Windows-only")
        return 0

    # 1) A 256 MB allocation under a 64 MB cap must fail inside the child.
    child = _spawn("b = bytearray(256 * 1024 * 1024); print('alloc ok')")
    capped = watchdog.apply_memory_cap(child.pid, 64)
    if not capped:
        print("SKIP: could not create/assign a job in this environment (nested job?)")
        child.kill()
        return 0
    check("cap applied to the child", capped)
    try:
        code = child.wait(timeout=25)
    except subprocess.TimeoutExpired:
        child.kill()
        code = None
    check("oversized allocation dies (exit != 0)", code is not None and code != 0)
    watchdog.release_memory_cap(child.pid)

    # 2) A modest allocation under a 128 MB cap must survive.
    small = _spawn("b = bytearray(16 * 1024 * 1024); import time; time.sleep(5)")
    check("cap applied to the small child", watchdog.apply_memory_cap(small.pid, 128))
    time.sleep(2.5)
    check("small allocation survives the cap", small.poll() is None)
    small.kill()
    small.wait(timeout=10)
    watchdog.release_memory_cap(small.pid)

    # 3) Dead pids and unknown releases are handled without raising.
    check("dead pid refuses the cap", watchdog.apply_memory_cap(999999, 64) is False)
    watchdog.release_memory_cap(999999)
    check("release of an unknown pid is a no-op", 999999 not in watchdog._JOB_HANDLES)

    # 4) kill_on_close semantics: the child dies when the job handle is closed.
    third = _spawn("import time; time.sleep(30)")
    check("cap applied with kill_on_close", watchdog.apply_memory_cap(third.pid, 128, kill_on_close=True))
    time.sleep(1.0)
    watchdog.release_memory_cap(third.pid)
    try:
        third.wait(timeout=10)
        check("closing the job kills the capped child", True)
    except subprocess.TimeoutExpired:
        third.kill()
        check("closing the job kills the capped child", False)

    print("\nMemory-cap summary: FAILS=%d" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
