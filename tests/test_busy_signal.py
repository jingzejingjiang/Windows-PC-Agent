r"""Standalone checks for the busy-vs-dead latch (decide_health_signal).

Run:
    .\.venv\Scripts\python.exe -u tests/test_busy_signal.py

Why this exists: the first implementation cleared busy_since in the same branch
that reported "wedged", so the 300s rule fired once and then reset - a truly
hung-but-listening server was never restarted. Adversarial review 2026-12-16.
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
    sig, since, note = watchdog.decide_health_signal(tcp_open=True, http_ok=True, busy_since=0.0, now=100.0)
    check("healthy clears the busy timer", sig and since == 0.0 and note == "ok")

    sig, since, note = watchdog.decide_health_signal(tcp_open=True, http_ok=False, busy_since=0.0, now=100.0)
    check("busy starts the timer and still reports healthy", sig and since == 100.0 and note == "busy")

    sig, since, note = watchdog.decide_health_signal(tcp_open=True, http_ok=False, busy_since=100.0, now=399.0)
    check("busy below the threshold is not a failure", sig and since == 100.0 and note == "busy")

    sig, since, note = watchdog.decide_health_signal(tcp_open=True, http_ok=False, busy_since=100.0, now=401.0)
    check("busy past the threshold wedges", (not sig) and since == 100.0 and note == "wedged")

    sig2, since2, note2 = watchdog.decide_health_signal(tcp_open=True, http_ok=False, busy_since=since, now=420.0)
    check("wedged latches on later ticks", (not sig2) and note2 == "wedged" and since2 == 100.0)

    sig, since, note = watchdog.decide_health_signal(tcp_open=False, http_ok=False, busy_since=100.0, now=200.0)
    check("closed port is unhealthy and clears the timer", (not sig) and since == 0.0 and note == "closed")

    since = 100.0
    streak = 0
    restart = False
    for step in range(6):
        now = 500.0 + step * 10
        sig, since, _note = watchdog.decide_health_signal(tcp_open=True, http_ok=False, busy_since=since, now=now)
        streak, restart, _reason = watchdog.evaluate_server_health(
            sig, started_at=0.0, now=now, unhealthy_streak=streak, grace_sec=1.0
        )
    check("latched wedged reaches the restart threshold", restart and streak == 6)

    print("\nBusy-signal summary: FAILS=%d" % len(FAILS))
    return 1 if FAILS else 0


if __name__ == "__main__":
    raise SystemExit(main())
