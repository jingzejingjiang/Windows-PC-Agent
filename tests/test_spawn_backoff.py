r"""Checks for the spawn-failure accounting (account_spawn_failure).

Run:
    .\.venv\Scripts\python.exe -u tests/test_spawn_backoff.py

Why this exists: only exit code 3 used to count as a start failure, so a crash or
import error died in ~1s and was respawned instantly forever (B1 production log:
"exited (code 1)" then a respawn 7s later, no backoff line anywhere). The limit
branch also slept 300s inside the loop, stalling the heartbeat for ~4 minutes.
"""

from __future__ import annotations

import sys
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


def main() -> int:
    streak, pause, note = watchdog.account_spawn_failure(0, 4)
    check("clean exit resets the streak and does not pause", streak == 0 and pause == 0.0 and note == "clean")

    streak, pause, note = watchdog.account_spawn_failure(1, 0)
    check("crashed import (exit 1) counts as a start failure", streak == 1 and pause == 5.0 and note == "backoff")

    streak, pause, note = watchdog.account_spawn_failure(3, 1)
    check("bind refused (exit 3) also counts", streak == 2 and pause == 10.0 and note == "backoff")

    streak, pause, note = watchdog.account_spawn_failure(None, 2)
    check("unknown exit code counts as a failure", streak == 3 and pause == 15.0 and note == "backoff")

    # Four failures: 5 + 10 + 15 + 20s of backoff, then the fifth hits the limit.
    total_pause = 0.0
    streak = 0
    for _ in range(watchdog.SPAWN_FAIL_LIMIT - 1):
        streak, pause, note = watchdog.account_spawn_failure(1, streak)
        total_pause += pause
        check(f"failure #{streak} backs off {pause:.0f}s", note == "backoff" and pause == 5.0 * streak)
    streak, pause, note = watchdog.account_spawn_failure(1, streak)
    check("limit reached resets the streak and pauses", streak == 0 and note == "limit" and pause == watchdog.SPAWN_FAIL_PAUSE_SEC)
    check("time to the limit stays bounded", total_pause == 50.0)

    # The 60s cap only matters if the limit is raised; keep it honest.
    saved = watchdog.SPAWN_FAIL_LIMIT
    try:
        watchdog.SPAWN_FAIL_LIMIT = 30
        _s, pause, note = watchdog.account_spawn_failure(1, 20)
        check("backoff is capped at 60s", note == "backoff" and pause == 60.0)
    finally:
        watchdog.SPAWN_FAIL_LIMIT = saved

    print("\nSpawn-backoff summary: FAILS=%d" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
