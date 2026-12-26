"""Bounded operational errors and exits; never store request or exception text."""
from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path

LIMIT = 64 * 1024
LOG = Path(__file__).resolve().parent / "logs" / "agent-errors.log"

EVENTS = {
    "python_error": "ERROR",
    "server_start_error": "ERROR", "watchdog_error": "ERROR",
    "origin_unavailable": "ERROR", "agent_exit": "EXIT",
}
TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_.-]{0,95}\Z")


def record(event, *, log_path=LOG, limit=LIMIT, pid=None, code=None,
           kind=None, line=None, source=None):
    level = EVENTS.get(event)
    if level is None or limit < 256:
        return False
    path = Path(log_path)
    row = {"at": datetime.now().astimezone().isoformat(timespec="seconds"),
           "level": level, "event": event}
    for key, value in (("pid", pid), ("code", code), ("line", line)):
        if type(value) is int and -(1 << 63) <= value < (1 << 64):
            row[key] = value
    for key, value in (("kind", kind), ("source", source)):
        if isinstance(value, str) and TOKEN.fullmatch(value):
            row[key] = value
    data = (json.dumps(row, separators=(",", ":")) + "\n").encode("ascii")
    if len(data) > limit:
        return False
    tmp = path.with_name(path.name + ".tmp")
    try:
        with path.with_name(path.name + ".lock").open("a+b") as lock:
            # A short OS-file lock serializes the server, supervisor, and
            # fallback watcher. A dead process cannot leave it held.
            for _ in range(4):
                try:
                    lock.seek(0)
                    if os.name == "nt":
                        import msvcrt
                        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    time.sleep(0.005)
            else:
                return False
            old = b""
            try:
                with path.open("rb") as existing:
                    existing.seek(0, os.SEEK_END)
                    start = max(0, existing.tell() - limit)
                    existing.seek(start)
                    old = existing.read(limit)
                    if start:
                        old = old.partition(b"\n")[2]
                    if old and not old.endswith(b"\n"):
                        old = old.rpartition(b"\n")[0]
                        old = old + b"\n" if old else b""
            except FileNotFoundError:
                pass
            merged = old + data
            if len(merged) > limit:
                cut = len(merged) - limit
                if merged[cut - 1:cut] != b"\n":
                    cut = merged.find(b"\n", cut) + 1
                merged = merged[cut:]
            try:
                tmp.write_bytes(merged)
                os.replace(tmp, path)
            finally:
                tmp.unlink(missing_ok=True)
        return True
    except OSError:
        # Do not break service/recovery if diagnostics cannot be written.
        return False


class FaultHandler(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.ERROR)

    def emit(self, entry):
        exc = entry.exc_info[0] if entry.exc_info else None
        record("python_error", pid=os.getpid(), kind=exc.__name__ if exc else None,
               source=entry.name, line=entry.lineno)


def install_logging():
    handler = FaultHandler()
    logging.getLogger().addHandler(handler)
    # Uvicorn's default config makes its parent logger not propagate to root.
    server_logger = logging.getLogger("uvicorn")
    if not server_logger.propagate:
        server_logger.addHandler(handler)
    return handler


if __name__ == "__main__":
    # Narrow entry point used only by the existing health check on outage.
    if len(sys.argv) != 3 or sys.argv[1] != "origin-unavailable":
        sys.exit(2)
    try:
        expected_pid = int(sys.argv[2])
    except ValueError:
        sys.exit(2)
    sys.exit(0 if record("origin_unavailable", pid=expected_pid or None) else 1)
