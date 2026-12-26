r"""
Watchdog for the Gemini PC Agent.

Keeps the MCP server and the public tunnel alive:
  - restarts the MCP server if it crashes
  - restarts the tunnel if it drops
  - writes a heartbeat file so `status` can tell whether it is alive
  - executes local scheduled tasks with full security pipeline (Phase 0 P0-08)

Run detached (see start.ps1). Logs to logs\\watchdog.log.

Configuration comes from logs\\runtime.json, NOT from environment variables:
the process is spawned through WMI, which does not inherit the parent's
environment.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

import agent_fault_log
import config as cfg
import platform_os as pos
import security
import tailscale_manager as tsm

BASE = Path(__file__).resolve().parent
LOGS = BASE / "logs"
SHOTS = BASE / "shots"
TASKS_FILE = BASE / "tasks.json"
LOGS.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOGS / "watchdog.log"
HEARTBEAT = LOGS / "heartbeat.json"
STATE = LOGS / "watchdog-state.json"
RUNTIME = LOGS / "runtime.json"

DEFAULT_PORT = 8767
RESTART_DELAY = 5
HEARTBEAT_INTERVAL = 30
SERVER_STARTUP_GRACE_SEC = 20.0
HEALTH_FAIL_RESTART_THRESHOLD = 6
# Runtime tolerance before a launched-but-silent instance is declared wedged.
# A stalled box can take far longer than the 20s unit-test grace to reach /health;
# killing it mid-startup is what produced the 00:31-00:50 restart livelock.
RUNTIME_STARTUP_GRACE_SEC = float(os.environ.get("GPA_STARTUP_GRACE_SEC", "90") or 90)
# How long to wait for a terminated instance to really disappear before spawning again.
STOP_CONFIRM_SEC = 15.0
PORT_FREE_WAIT_SEC = 20.0
# A listening server whose /health stalls is usually running a slow synchronous
# tool call, not dead: 170s/88s stalls on 2026-12-16 each triggered a restart that
# cancelled the work and primed the next stall. Only a port that stays closed, or a
# health stall longer than this, counts as wedged.
BUSY_RESTART_SEC = float(os.environ.get("GPA_BUSY_RESTART_SEC", "300") or 300)
# Consecutive start failures before restarts pause. Any nonzero exit counts: exit 3
# is uvicorn STARTUP_FAILURE (bind refused) but a crash or import error dies just as
# fast, and an unbounded instant respawn loop reaches ~700 spawns/hour.
SPAWN_FAIL_LIMIT = 5
SPAWN_FAIL_PAUSE_SEC = float(os.environ.get("GPA_SPAWN_PAUSE_SEC", "300") or 300)
# Hard per-process commit ceilings via Job Objects: a runaway allocation fails
# inside the process instead of starving the box (0.6 GB free on 2026-12-17).
# Windows enforces the tightest inherited Job Object limit on each child.
# Match the server by default so the watchdog does not cap it at 128 MiB.
SERVER_MEMORY_LIMIT_MB = int(os.environ.get("GPA_SERVER_MEM_MB", "512") or 0)
WATCHDOG_MEMORY_LIMIT_MB = int(os.environ.get("GPA_WATCHDOG_MEM_MB", "512") or 0)

TAILSCALE_FALLBACKS = (r"C:\Program Files\Tailscale\tailscale.exe",)
CLOUDFLARED_FALLBACKS = (
    r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
    r"C:\Program Files\cloudflared\cloudflared.exe",
)

# Set from runtime.json at startup.
PORT = DEFAULT_PORT
_STOP_REQUESTED = False

# HMAC key for task integrity (dedicated key stored in protected file)
_TASK_HMAC_KEY: bytes | None = None
_TASK_HMAC_KEY_ID: str | None = None
_TASK_HMAC_KEY_FILE = BASE / "logs" / "task-integrity.key"
_TASKS_LOCK = threading.RLock()
_KEY_ROTATION_LOCK = threading.RLock()
# For cross-process key rotation detection
_KEY_FILE_MTIME: float | None = None


def _load_or_create_integrity_key() -> tuple[bytes, str]:
    """
    Load or create the dedicated task integrity key.

    Returns (key, key_id).
    Key is stored in a protected file with restricted permissions.
    Automatically detects cross-process key rotation by checking file mtime.
    """
    global _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID, _KEY_FILE_MTIME

    # Check if key file has been modified externally (cross-process rotation)
    current_mtime = None
    if _TASK_HMAC_KEY_FILE.exists():
        try:
            current_mtime = _TASK_HMAC_KEY_FILE.stat().st_mtime
        except OSError:
            pass

    if (_TASK_HMAC_KEY is not None and _TASK_HMAC_KEY_ID is not None
            and _KEY_FILE_MTIME is not None
            and current_mtime is not None
            and current_mtime <= _KEY_FILE_MTIME):
        return _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID

    with _KEY_ROTATION_LOCK:
        # Double-check after acquiring lock
        if (_TASK_HMAC_KEY is not None and _TASK_HMAC_KEY_ID is not None
                and _KEY_FILE_MTIME is not None
                and current_mtime is not None
                and current_mtime <= _KEY_FILE_MTIME):
            return _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID

        # Try to load existing key
        if _TASK_HMAC_KEY_FILE.exists():
            try:
                key_data = json.loads(_TASK_HMAC_KEY_FILE.read_text(encoding="utf-8"))
                key_b64 = key_data.get("key")
                key_id = key_data.get("key_id")
                created_at = key_data.get("created_at")

                if key_b64 and key_id:
                    import base64
                    key = base64.b64decode(key_b64)
                    if len(key) == 32:  # 256-bit key
                        _TASK_HMAC_KEY = key
                        _TASK_HMAC_KEY_ID = key_id
                        _KEY_FILE_MTIME = current_mtime
                        log(f"Loaded task integrity key (id={key_id}, created={created_at})")
                        return _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID
            except (OSError, ValueError, KeyError) as exc:
                log(f"Failed to load integrity key: {exc}; generating new key")

        # Generate new key
        import base64
        import secrets
        new_key = secrets.token_bytes(32)
        new_key_id = f"tik_{datetime.now().strftime('%Y%m%d_%H%M%S')}_{secrets.token_hex(4)}"

        key_data = {
            "key": base64.b64encode(new_key).decode("ascii"),
            "key_id": new_key_id,
            "created_at": datetime.now().isoformat(),
        }

        # Write atomically with restricted permissions
        tmp = _TASK_HMAC_KEY_FILE.with_suffix(".tmp")
        tmp.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(json.dumps(key_data, indent=2), encoding="utf-8")
        try:
            pos.restrict_file_permissions(tmp)
        except Exception:
            pass
        os.replace(tmp, _TASK_HMAC_KEY_FILE)

        _TASK_HMAC_KEY = new_key
        _TASK_HMAC_KEY_ID = new_key_id
        _KEY_FILE_MTIME = _TASK_HMAC_KEY_FILE.stat().st_mtime
        log(f"Generated new task integrity key (id={new_key_id})")
        return new_key, new_key_id


def _get_task_hmac_key() -> bytes:
    """Get the current task integrity key."""
    key, _ = _load_or_create_integrity_key()
    return key


def _get_task_hmac_key_id() -> str:
    """Get the current task integrity key ID."""
    _, key_id = _load_or_create_integrity_key()
    return key_id


def _invalidate_integrity_key() -> None:
    """Invalidate the current integrity key (e.g., on admin token rotation)."""
    global _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID, _KEY_FILE_MTIME
    with _KEY_ROTATION_LOCK:
        _TASK_HMAC_KEY = None
        _TASK_HMAC_KEY_ID = None
        _KEY_FILE_MTIME = None
        # Remove the key file
        if _TASK_HMAC_KEY_FILE.exists():
            try:
                _TASK_HMAC_KEY_FILE.unlink()
                log("Invalidated task integrity key file")
            except OSError:
                pass


def _rotate_integrity_key() -> tuple[bytes, str]:
    """Rotate the integrity key to a new one."""
    global _TASK_HMAC_KEY, _TASK_HMAC_KEY_ID
    with _KEY_ROTATION_LOCK:
        # Invalidate current
        _TASK_HMAC_KEY = None
        _TASK_HMAC_KEY_ID = None
        if _TASK_HMAC_KEY_FILE.exists():
            try:
                _TASK_HMAC_KEY_FILE.unlink()
            except OSError:
                pass
        # Generate new
        return _load_or_create_integrity_key()


def _compute_task_hmac(task_spec: dict) -> str:
    """Compute HMAC over full task execution specification with key ID."""
    # Canonical spec: command, cwd, schedule_type, interval/daily_time, enabled, id
    spec = {
        "command": task_spec.get("command", ""),
        "cwd": task_spec.get("cwd", ""),
        "schedule_type": task_spec.get("schedule_type", ""),
        "interval_minutes": task_spec.get("interval_minutes"),
        "daily_time": task_spec.get("daily_time"),
        "enabled": task_spec.get("enabled", True),
        "id": task_spec.get("id", ""),
        "name": task_spec.get("name", ""),
    }
    canon = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = _get_task_hmac_key()
    key_id = _get_task_hmac_key_id()
    # Include key_id in the HMAC for key rotation detection
    hmac_input = f"{key_id}:{canon}"
    return hmac.new(key, hmac_input.encode("utf-8"), hashlib.sha256).hexdigest()


def _verify_task_hmac(task_spec: dict) -> bool:
    """Verify HMAC on task specification."""
    expected = task_spec.get("hmac")
    if not expected:
        return False
    computed = _compute_task_hmac(task_spec)
    return hmac.compare_digest(expected, computed)


def _tailscale_bin() -> str | None:
    return pos.find_binary("tailscale", TAILSCALE_FALLBACKS)


def _cloudflared_bin() -> str | None:
    return pos.find_binary("cloudflared", CLOUDFLARED_FALLBACKS)


def _on_stop_signal(_signum, _frame) -> None:
    global _STOP_REQUESTED
    _STOP_REQUESTED = True


def ignore_console_signals() -> None:
    """Protect watchdog from wrapper console teardown on Windows and SIGHUP on Linux."""
    if pos.IS_WINDOWS:
        for name in ("SIGINT", "SIGBREAK", "SIGTERM"):
            sig = getattr(signal, name, None)
            if sig is None:
                continue
            try:
                signal.signal(sig, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
        return

    for name in ("SIGHUP", "SIGINT"):
        sig = getattr(signal, name, None)
        if sig is not None:
            try:
                signal.signal(sig, signal.SIG_IGN)
            except (OSError, ValueError):
                pass
    try:
        signal.signal(signal.SIGTERM, _on_stop_signal)
    except (OSError, ValueError):
        pass


def log(msg: str) -> None:
    stamp = datetime.now().isoformat(timespec="seconds")
    try:
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {msg}\n")
    except OSError:
        pass


def port_alive(port: int) -> bool:
    """True only when a connect succeeds.

    On this box an unbound localhost port *times out* instead of refusing, so a
    timeout cannot be read as "occupied" - that would make every probe look alive.
    A listener whose accept queue is full is caught downstream by the bind failure
    (uvicorn exits 3) plus the start-failure backoff.
    """
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1.0):
            return True
    except OSError:
        return False


def port_bindable(port: int) -> bool:
    """Authoritative "is the port free" test: try to bind it ourselves.

    connect() cannot answer this here (closed ports time out), and bind is exactly
    what the next instance will do - Windows refuses a bind over a live listener.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", int(port)))
        return True
    except OSError:
        return False
    finally:
        try:
            sock.close()
        except OSError:
            pass


def http_health_alive(port: int, timeout: float = 3.0) -> bool:
    """Return True iff local MCP /health responds HTTP 200 with status=='ok'."""
    url = f"http://127.0.0.1:{int(port)}/health"
    try:
        with urllib.request.urlopen(url, timeout=float(timeout)) as resp:
            if getattr(resp, "status", None) != 200:
                return False
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            return isinstance(data, dict) and data.get("status") == "ok"
    except (OSError, ValueError, urllib.error.URLError):
        return False


def decide_health_signal(
    *,
    tcp_open: bool,
    http_ok: bool,
    busy_since: float,
    now: float,
    busy_restart_sec: float = BUSY_RESTART_SEC,
) -> tuple[bool, float, str]:
    """Map raw probes to the signal fed into evaluate_server_health.

    A listening socket whose /health stalls is usually a long synchronous tool
    call, so it counts as healthy - but only up to `busy_restart_sec`. Past that
    the stall is *latched* as unhealthy (busy_since is preserved) so the failure
    streak can actually reach the restart threshold; clearing the timer here
    turned the whole rule into a 300s one-shot that never restarted anything.
    """
    if tcp_open and http_ok:
        return True, 0.0, "ok"
    if tcp_open:
        started = busy_since or now
        if (now - started) > busy_restart_sec:
            return False, started, "wedged"
        return True, started, "busy"
    return False, 0.0, "closed"


def evaluate_server_health(
    healthy: bool,
    *,
    started_at: float,
    now: float,
    unhealthy_streak: int,
    grace_sec: float = SERVER_STARTUP_GRACE_SEC,
    threshold: int = HEALTH_FAIL_RESTART_THRESHOLD,
) -> tuple[int, bool, str]:
    """Track consecutive unhealthy probes and decide when to restart a wedged server."""
    if healthy:
        return 0, False, "ok"
    if (now - started_at) < grace_sec:
        return 0, False, "startup_grace"
    new_streak = int(unhealthy_streak) + 1
    if new_streak >= int(threshold):
        return new_streak, True, "wedged_threshold_reached"
    return new_streak, False, "unhealthy_probe"


def account_spawn_failure(code: int | None, streak: int) -> tuple[int, float, str]:
    """Turn one server exit into (new_streak, pause_sec, note).

    The caller holds the pause instead of sleeping: sleeping inside the loop stops
    the heartbeat, and every reader (status pages, start.ps1, doctor) treats a
    stale heartbeat as a dead supervisor - a 300s sleep read as 4 minutes of DEAD.
    Exit 0 is a requested stop, not a fault, so it neither counts nor pauses.
    """
    if code == 0:
        return 0, 0.0, "clean"
    streak = int(streak) + 1
    if streak >= SPAWN_FAIL_LIMIT:
        return 0, SPAWN_FAIL_PAUSE_SEC, "limit"
    return streak, min(60.0, 5.0 * streak), "backoff"


def _mark_restart_limit(reason: str) -> None:
    """Record that restarts are paused; health-watch.ps1 alerts on the file."""
    try:
        (LOGS / "RESTART_LIMIT_HIT").write_text(
            f"{datetime.now().isoformat(timespec='seconds')} {reason}", encoding="utf-8"
        )
    except OSError as exc:
        # Silence here means the limit is invisible to health-watch; say it.
        log(f"could not write RESTART_LIMIT_HIT: {exc}")


def _read_pid_file(path: Path) -> int | None:
    try:
        value = int(path.read_text(encoding="utf-8").strip())
        return value if value > 0 else None
    except (OSError, ValueError):
        return None


def _port_owner_pid(port: int) -> int | None:
    """Best-effort owning PID of the listening socket on `port`."""
    try:
        if pos.IS_WINDOWS:
            out = subprocess.run(
                ["netstat", "-ano", "-p", "TCP"],
                capture_output=True,
                text=True,
                errors="replace",
                timeout=5,
                creationflags=pos.CREATE_NO_WINDOW,
            ).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 5 or parts[0].upper() != "TCP":
                    continue
                if parts[3].upper() != "LISTENING" or not parts[1].endswith(f":{int(port)}"):
                    continue
                try:
                    return int(parts[4])
                except ValueError:
                    continue
        else:
            import psutil

            for conn in psutil.net_connections(kind="tcp"):
                if conn.status == "LISTEN" and conn.laddr and conn.laddr.port == int(port) and conn.pid:
                    return int(conn.pid)
    except Exception:
        return None
    return None


def _last_startup_stage(logs_dir: Path | None = None) -> str:
    """Last breadcrumb written by the server, for post-mortem of silent starts.

    The file is global, so it can belong to a *previous* instance: report it as
    stale unless the pid is still alive and the timestamp is recent, otherwise the
    log points at a dead process (observed 2026-12-16 19:59).
    """
    path = Path(logs_dir or LOGS) / "startup-stage.json"
    try:
        import json as _json

        data = _json.loads(path.read_text(encoding="utf-8"))
        pid = int(data.get("pid") or 0)
        at = datetime.fromisoformat(str(data.get("at")))
        age = (datetime.now() - at).total_seconds()
        fresh = pos.pid_exists(pid) and age < 600
        return f"{data.get('stage')}@{data.get('at')} pid={pid}{'' if fresh else ' STALE'}"
    except Exception:
        return "unknown"


def wait_port_free(port: int, timeout: float = PORT_FREE_WAIT_SEC) -> bool:
    """Wait until the port is both bindable *and* unreachable.

    bind() alone is not enough: a holder listening on 0.0.0.0 (or dual-stack) still
    lets a second process bind 127.0.0.1, which produced two servers on one port in
    the B1 experiment. Conversely connect() alone cannot see a bare bind() or a full
    accept queue. Require both signals.
    """
    deadline = time.monotonic() + max(0.0, float(timeout))
    while True:
        if port_bindable(port) and not port_alive(port):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.25)


def _server_pid_path(logs_dir: Path, port: int | None = None) -> Path:
    """server.py names its pid file `server.pid` for the default port and
    `server-<port>.pid` otherwise; reading the wrong one mixed up instances."""
    port = int(port if port is not None else PORT)
    if port == int(cfg.get("server.port", DEFAULT_PORT) or DEFAULT_PORT):
        return Path(logs_dir) / "server.pid"
    return Path(logs_dir) / f"server-{port}.pid"


def _collect_stop_pids(pid: int, logs_dir: Path, port: int | None = None) -> list[int]:
    """PIDs that must die for a clean stop.

    The Popen PID is the venv launcher trampoline (uv venvs exec a child), so the
    server's own pid file for *this* port is also a candidate. The socket owner is
    never added on its own: `admin.py` imports this module with the default PORT,
    and killing "whoever owns PORT" would hit an unrelated service.
    """
    pids: list[int] = []
    for candidate in (int(pid), _read_pid_file(_server_pid_path(logs_dir, port))):
        if candidate and candidate > 0 and candidate not in pids:
            pids.append(candidate)
    return pids


def _is_own_server_pid(pid: int | None, logs_dir: Path | None = None, port: int | None = None) -> bool:
    """True when `pid` is the instance recorded for this port's pid file."""
    if not pid:
        return False
    return _read_pid_file(_server_pid_path(Path(logs_dir or LOGS), port)) == int(pid)


def matches_server_process(pid: int) -> bool:
    """A stale PID file must never authorize terminating another process."""
    if pid <= 0:
        return False
    script = str(BASE / "server.py")
    try:
        if not pos.IS_WINDOWS:
            args = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            return len(args) > 1 and Path(os.fsdecode(args[0])).name.startswith("python") and os.fsdecode(args[1]) == script
        # Compare inside PowerShell to avoid returning process arguments or
        # decoding non-ASCII installation paths through the console code page.
        check = (
            f"$p=Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}'; "
            "$path=[regex]::Escape($env:AGENT_SERVER_PATH); "
            """if ($p.Name -in @('python.exe','pythonw.exe') -and """
            r"""$p.CommandLine -match ('^(?:"[^"]+"|\S+)\s+"?' + $path + '"?(?:\s|$)')) {exit 0}; exit 1"""
        )
        return subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", check],
            env={**os.environ, "AGENT_SERVER_PATH": script},
            capture_output=True, timeout=8, creationflags=pos.CREATE_NO_WINDOW,
        ).returncode == 0
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def graceful_stop_process(
    pid: int,
    *,
    logs_dir: Path = LOGS,
    wait_sec: float = 15.0,
    confirm_sec: float = STOP_CONFIRM_SEC,
) -> bool:
    """Stop a managed instance; True only when every known PID is really gone.

    Never raises: a frozen child makes `taskkill` time out, and the caller must
    learn about it (False) instead of spawning a second instance over the port.
    Sentinels are cleaned in `finally` so a PID-reusing process cannot inherit them.
    """
    target_dir = Path(logs_dir)
    pids = _collect_stop_pids(pid, target_dir)
    alive_pids = [p for p in pids if pos.pid_exists(p)]
    sentinels: list[Path] = []
    try:
        if not alive_pids:
            return True
        if not all(matches_server_process(p) for p in alive_pids):
            log("Refusing stop: could not verify server process ownership")
            return False

        if pos.IS_WINDOWS:
            for p in alive_pids:
                sentinel = target_dir / f".graceful-stop-{p}"
                try:
                    sentinel.parent.mkdir(parents=True, exist_ok=True)
                    sentinel.write_text("", encoding="utf-8")
                    sentinels.append(sentinel)
                except OSError:
                    pass
        else:
            for p in alive_pids:
                pos.terminate_pid(p, force=False)

        deadline = time.monotonic() + max(0.2, float(wait_sec))
        while any(pos.pid_exists(p) for p in alive_pids) and time.monotonic() < deadline:
            time.sleep(0.15)

        for _attempt in range(2):
            remaining = [p for p in alive_pids if pos.pid_exists(p)]
            if not remaining:
                break
            for p in remaining:
                try:
                    if not matches_server_process(p):
                        continue
                    killed, msg = pos.terminate_pid(p, force=True)
                    if not killed:
                        # Exit codes matter: "Access is denied" looks like a clean stop
                        # if we only watch for exceptions.
                        log(f"force kill of PID {p} reported failure: {msg}")
                except Exception as exc:  # taskkill timeout on a frozen process tree
                    log(f"force kill of PID {p} failed: {exc}")
            # TerminateProcess is asynchronous: the kernel object lingers until the
            # target's pending I/O drains, so a zero exit code is not proof of death.
            confirm_deadline = time.monotonic() + max(0.0, float(confirm_sec))
            while time.monotonic() < confirm_deadline and any(pos.pid_exists(p) for p in alive_pids):
                time.sleep(0.25)

        survivors = [p for p in alive_pids if pos.pid_exists(p)]
        if survivors:
            log(f"PIDs still alive after force kill: {survivors}")
            return False
        return True
    finally:
        for sentinel in sentinels:
            try:
                sentinel.unlink(missing_ok=True)
            except OSError:
                pass


def read_state() -> dict:
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def write_state(**kw) -> None:
    data = read_state()
    data.update(kw)
    try:
        STATE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    except OSError:
        pass


def read_runtime() -> dict:
    """Read runtime.json written by start script or synced from config.json.

    WMI-spawned / systemd-spawned processes may not inherit shell environment variables,
    so runtime configuration is synchronized into logs/runtime.json.
    """
    try:
        c = cfg.load()
    except Exception:
        c = {}
    srv = (c.get("server") or {}) if isinstance(c, dict) else {}
    tun = (c.get("tunnel") or {}) if isinstance(c, dict) else {}
    adm = (c.get("admin") or {}) if isinstance(c, dict) else {}
    rt_cfg = {
        "mode": str(tun.get("mode", "none") or "none"),
        "expose": str(tun.get("expose", "private") or "private"),
        "https_port": tun.get("https_port", 443),
        "force_overwrite": bool(tun.get("force_overwrite", False)),
        "target": tun.get("target_port", srv.get("port", DEFAULT_PORT)),
        "port": srv.get("port", DEFAULT_PORT),
        "admin_enabled": bool(adm.get("enabled", True)),
        "admin_port": adm.get("port", 8768),
    }
    try:
        data = json.loads(RUNTIME.read_text(encoding="utf-8-sig"))
        rt_cfg.update({k: v for k, v in data.items() if v is not None})
    except (OSError, ValueError):
        pass
    return rt_cfg


def sync_runtime_from_config(base_dir: Path | None = None) -> dict:
    """Refresh non-secret runtime options atomically."""
    root = Path(base_dir).resolve() if base_dir is not None else BASE
    logs_dir = root / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    runtime_path = RUNTIME if base_dir is None else (logs_dir / "runtime.json")

    c = cfg.load(force=True)
    srv = (c.get("server") or {}) if isinstance(c, dict) else {}
    tun = (c.get("tunnel") or {}) if isinstance(c, dict) else {}
    adm = (c.get("admin") or {}) if isinstance(c, dict) else {}
    srv_port = int(srv.get("port", DEFAULT_PORT) or DEFAULT_PORT)
    rt = {
        "mode": str(tun.get("mode", "none") or "none"),
        "expose": str(tun.get("expose", "private") or "private"),
        "https_port": int(tun.get("https_port", 443) or 443),
        "force_overwrite": bool(tun.get("force_overwrite", False)),
        "target": int(tun.get("target_port", srv_port) or srv_port),
        "port": srv_port,
        "admin_enabled": bool(adm.get("enabled", True)),
        "admin_port": int(adm.get("port", 8768) or 8768),
    }
    security._write_json_atomic(runtime_path, rt)
    return rt


_JOB_HANDLES: dict[int, object] = {}


def apply_memory_cap(pid: int, limit_mb: int, *, kill_on_close: bool = True) -> bool:
    """Put `pid` in a Job Object with a hard per-process commit limit.

    Windows-only; returns False (and leaves the process uncapped) when the job
    cannot be created or assigned - e.g. the process already sits in a job that
    forbids nesting. Children the process spawns inherit job membership, but the
    limit itself is per-process, so a tool's browser subprocess is capped
    separately rather than sharing the server's budget.
    """
    if not pos.IS_WINDOWS or int(limit_mb) <= 0:
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        class _IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class _BASIC_LIMITS(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", ctypes.c_uint32),
                ("SchedulingClass", ctypes.c_uint32),
            ]

        class _EXTENDED_LIMITS(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", _BASIC_LIMITS),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
        JobObjectExtendedLimitInformation = 9
        PROCESS_SET_QUOTA = 0x0100
        PROCESS_TERMINATE = 0x0001

        kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return False
        flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
        if kill_on_close:
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        info = _EXTENDED_LIMITS()
        info.BasicLimitInformation.LimitFlags = flags
        info.ProcessMemoryLimit = int(limit_mb) * 1024 * 1024
        if not kernel32.SetInformationJobObject(
            job, JobObjectExtendedLimitInformation, ctypes.byref(info), ctypes.sizeof(info)
        ):
            kernel32.CloseHandle(job)
            return False

        handle = kernel32.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, int(pid))
        if not handle:
            kernel32.CloseHandle(job)
            return False
        try:
            ok = bool(kernel32.AssignProcessToJobObject(job, handle))
        finally:
            kernel32.CloseHandle(handle)
        if not ok:
            kernel32.CloseHandle(job)
            return False
        # Keep the job handle open: with KILL_ON_JOB_CLOSE, closing it kills the
        # process, and a GC'd handle would kill a healthy server.
        _JOB_HANDLES[int(pid)] = job
        return True
    except Exception as exc:  # pragma: no cover - platform specific
        log(f"memory cap failed for pid {pid}: {exc}")
        return False


def release_memory_cap(pid: int) -> None:
    """Close the job handle once the process is gone (no-op if never capped)."""
    job = _JOB_HANDLES.pop(int(pid), None)
    if job is None or not pos.IS_WINDOWS:
        return
    try:
        import ctypes

        ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(job)
    except Exception as exc:  # pragma: no cover
        log(f"release_memory_cap({pid}) failed: {exc}")


def spawn_server(port: int) -> subprocess.Popen:
    # Prefer the project venv: it pins `mcp` to a known-good version, so a
    # system-wide pip upgrade cannot break this agent.
    python = str(pos.venv_python(BASE, windowed=False))
    out = open(LOGS / "server.out.log", "a", encoding="utf-8")
    err = open(LOGS / "server.err.log", "a", encoding="utf-8")
    log(f"starting MCP server on port {port} (python: {python})")
    kwargs = pos.subprocess_popen_kwargs(detached=True, no_window=True)
    env = pos.gui_env() if not pos.IS_WINDOWS else dict(os.environ)
    # Without this a force-killed instance loses its buffered traceback, leaving the
    # outage window blank in server.err.log (seen 2026-12-16 00:34-00:51).
    env["PYTHONUNBUFFERED"] = "1"
    if read_runtime().get("mode") == "cloudflare":
        env["PC_AGENT_QUICK_TUNNEL"] = "1"
    kwargs["env"] = env
    proc = subprocess.Popen(
        [python, str(BASE / "server.py"), str(port)],
        cwd=str(BASE),
        stdout=out,
        stderr=err,
        close_fds=True,
        **kwargs,
    )
    _SPAWNED_PIDS.add(proc.pid)
    if SERVER_MEMORY_LIMIT_MB > 0:
        if apply_memory_cap(proc.pid, SERVER_MEMORY_LIMIT_MB):
            log(f"memory cap: server pid {proc.pid} limited to {SERVER_MEMORY_LIMIT_MB} MB")
        else:
            log(f"memory cap: server pid {proc.pid} could not be capped - running uncapped")
    return proc


def spawn_admin(port: int) -> subprocess.Popen:
    python = str(pos.venv_python(BASE, windowed=False))
    out = open(LOGS / "admin.out.log", "a", encoding="utf-8")
    err = open(LOGS / "admin.err.log", "a", encoding="utf-8")
    log(f"starting admin dashboard on 127.0.0.1:{port} (python: {python})")
    kwargs = pos.subprocess_popen_kwargs(detached=True, no_window=True)
    if not pos.IS_WINDOWS:
        kwargs["env"] = pos.gui_env()
    return subprocess.Popen(
        [python, str(BASE / "admin.py"), str(port)],
        cwd=str(BASE),
        stdout=out,
        stderr=err,
        close_fds=True,
        **kwargs,
    )


_LAST_TUNNEL_RESULT: dict | None = None


def spawn_tunnel(
    mode: str,
    target: str | int,
    port: int,
    expose: str = "public",
    https_port: int = 443,
    force_overwrite: bool = False,
) -> subprocess.Popen | None:
    """mode: 'tailscale' | 'cloudflare' | 'none'; expose: 'public' (funnel) | 'private' (serve)."""
    global _LAST_TUNNEL_RESULT
    if mode == "none":
        return None

    if mode == "tailscale":
        ts_bin = _tailscale_bin()
        if not ts_bin:
            log("tailscale executable not found")
            return None
        res = tsm.safe_apply_tunnel(
            ts_bin,
            https_port=int(https_port),
            target_port=int(target),
            expose=expose,
            force_overwrite=bool(force_overwrite),
        )
        _LAST_TUNNEL_RESULT = res
        action = res.get("action")
        if res.get("ok"):
            log(f"tailscale {action} on --https={https_port} -> 127.0.0.1:{target} ({expose})")
        else:
            log(f"tailscale {action}: {res.get('error')}")
        return None

    cf_bin = _cloudflared_bin()
    if not cf_bin:
        log("cloudflared not found")
        return None
    cmd = [
        cf_bin,
        "tunnel",
        "--no-autoupdate",
        "--url",
        f"http://127.0.0.1:{port}",
    ]
    log(f"starting cloudflared quick tunnel -> {cmd[-1]}")

    out = open(LOGS / "tunnel.log", "a", encoding="utf-8")
    err = open(LOGS / "tunnel.err.log", "a", encoding="utf-8")
    return subprocess.Popen(
        cmd,
        cwd=str(BASE),
        stdout=out,
        stderr=err,
        env=pos.filter_subprocess_env(),
        **pos.subprocess_popen_kwargs(detached=False, no_window=True),
    )


def tailscale_funnel_configured(
    expose: str = "public",
    https_port: int = 443,
    target_port: int | None = None,
) -> bool:
    """True only when tailscaled holds our agent-owned mapping on `https_port`."""
    ts_bin = _tailscale_bin()
    if not ts_bin:
        return False
    target = int(target_port if target_port is not None else PORT)
    try:
        return tsm.is_agent_tunnel_configured(
            ts_bin,
            https_port=int(https_port),
            target_port=target,
            expose=expose,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def run_maintenance() -> None:
    """F-302: Prune old screenshots and rotate oversized log files."""
    try:
        c = cfg.load()
        max_shots = int((c.get("features") or {}).get("shots_max_files", 50))
        max_log_bytes = int((c.get("logging") or {}).get("audit_max_bytes", 10_485_760))
    except Exception:
        max_shots = 50
        max_log_bytes = 10_485_760

    if SHOTS.exists() and max_shots > 0:
        try:
            pics = sorted(
                [p for p in SHOTS.iterdir() if p.is_file() and p.suffix.lower() in (".png", ".jpg", ".jpeg", ".webp")],
                key=lambda p: p.stat().st_mtime,
                reverse=True,
            )
            for stale in pics[max_shots:]:
                stale.unlink(missing_ok=True)
        except OSError:
            pass

    if max_log_bytes > 0:
        for fname in ("actions.log", "watchdog.log", "server.out.log", "server.err.log", "admin.out.log", "admin.err.log"):
            lp = LOGS / fname
            try:
                if lp.exists() and lp.stat().st_size > max_log_bytes:
                    bak = LOGS / f"{fname}.1"
                    if bak.exists():
                        bak.unlink(missing_ok=True)
                    lp.replace(bak)
                    log(f"rotated log {fname} (> {max_log_bytes} bytes)")
            except OSError:
                pass


_RUNNING_TASK_IDS: set[str] = set()


def execute_task_with_security(task_spec: dict, *, skip_hmac: bool = False) -> tuple[int, str]:
    """
    Unified task execution with full security pipeline.

    Used by both the scheduler and the Dashboard manual run.
    Returns (exit_code, output_tail).

    Args:
        task_spec: Task specification dict with command, cwd, id, name, etc.
        skip_hmac: If True, skip HMAC verification (for newly created tasks before persistence).
                   Should be False for tasks loaded from tasks.json.

    Raises:
        ValueError: If any security check fails (HMAC, policy, denylist, path, scope, etc.)
    """
    tid = str(task_spec.get("id", ""))
    cmd = str(task_spec.get("command", "")).strip()
    cwd = str(task_spec.get("cwd") or BASE)
    task_name = str(task_spec.get("name", tid))

    if not cmd:
        raise ValueError("Empty command")

    # HMAC integrity verification (skip for newly created tasks)
    if not skip_hmac and not _verify_task_hmac(task_spec):
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=hmac_invalid")
        log(f"task '{task_name}' blocked: HMAC verification failed")
        raise ValueError("HMAC verification failed")

    # Check active security policy (read_only blocks execution)
    c = cfg.load()
    active_profile = str(c.get("security", {}).get("active_profile", "") or "")
    if active_profile == "read_only":
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=read_only_mode")
        log(f"task '{task_name}' blocked: read_only mode active")
        raise ValueError("Execution blocked: read_only mode active")

    # Command validation (denylist)
    ok_cmd, reason_cmd = security.check_command(cmd)
    if not ok_cmd:
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=command_denied detail={reason_cmd}")
        log(f"task '{task_name}' blocked: {reason_cmd}")
        raise ValueError(reason_cmd)

    # Working directory path security
    ok_path, reason_path = security.check_path_access(cwd, tool_name="task_scheduler")
    if not ok_path:
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=path_denied cwd={cwd}")
        log(f"task '{task_name}' blocked: {reason_path}")
        raise ValueError(reason_path)

    # Access Scope enforcement
    scope_ok, scope_msg, _ = security.check_access_scope("run_command", {"command": cmd, "cwd": cwd})
    if not scope_ok:
        security.audit_log("task_blocked", f"id={tid} name={task_name} reason=access_scope cwd={cwd}")
        log(f"task '{task_name}' blocked: {scope_msg}")
        raise ValueError(scope_msg)

    # Safe working directory default (outside BASE if not explicitly set)
    if not task_spec.get("cwd"):
        cwd = str(BASE / "tasks_workdir")
        Path(cwd).mkdir(parents=True, exist_ok=True)
    effective_cwd = cwd if Path(cwd).is_dir() else str(BASE)

    # Execute via shared Process Supervisor with subprocess env isolation (no inherited secrets)
    safe_env = pos.filter_subprocess_env()
    rc = -1
    out_tail = ""
    try:
        import process_supervisor

        sup = process_supervisor.get_supervisor()
        meta = sup.start_job(
            cmd,
            cwd=effective_cwd,
            label=f"task:{task_name[:45]}",
            hard_timeout=300,
            check_security=False,
            env=safe_env,
        )
        snap = sup.wait_job_sync(meta["id"], timeout=305.0)
        if not snap:
            rc = -1
            out_tail = security.sanitize_output("ERROR: Process Supervisor returned empty job snapshot")
        elif snap.get("status") == "timed_out":
            rc = -2
            out_tail = security.sanitize_output("ERROR: Task timed out after 300 seconds")
        else:
            raw_rc = snap.get("exit_code")
            rc = int(raw_rc) if raw_rc is not None else -1
            combined = snap.get("output_tail") or ""
            out_tail = security.sanitize_output(combined.strip()[-1000:])
    except Exception as exc:
        rc = -1
        out_tail = security.sanitize_output(f"ERROR: {exc}")

    # Audit log to actions.log
    security.audit_log("task_executed", f"id={tid} name={task_name} exit={rc} cwd={cwd}")
    log(f"task '{task_name}' finished (exit={rc})")

    return rc, out_tail


def _exec_scheduled_task(task: dict) -> None:
    """Execute scheduled task with full security pipeline (Phase 0 P0-08)."""
    tid = str(task.get("id", ""))
    try:
        rc, out_tail = execute_task_with_security(task, skip_hmac=False)
    except ValueError as exc:
        _RUNNING_TASK_IDS.discard(tid)
        return

    # Update task record with race-free write
    with _TASKS_LOCK:
        try:
            items = json.loads(TASKS_FILE.read_text(encoding="utf-8-sig")) if TASKS_FILE.exists() else []
            if isinstance(items, list):
                for it in items:
                    if it.get("id") == tid:
                        it["last_run_ts"] = time.time()
                        it["last_run_at"] = datetime.now().isoformat(timespec="seconds")
                        it["last_exit_code"] = rc
                        it["last_output"] = out_tail
                        break
                tmp = TASKS_FILE.with_suffix(".json.tmp")
                tmp.write_text(json.dumps(items, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                os.replace(tmp, TASKS_FILE)
        except Exception:
            pass

    _RUNNING_TASK_IDS.discard(tid)


def run_due_scheduled_tasks() -> None:
    """F-303: Run due local scheduled tasks from tasks.json without Gemini."""
    try:
        if not cfg.get("features.scheduled_tasks", True):
            return
    except Exception:
        pass
    if not TASKS_FILE.exists():
        return
    try:
        items = json.loads(TASKS_FILE.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return
    if not isinstance(items, list):
        return

    now = time.time()
    now_dt = datetime.now()
    hhmm = now_dt.strftime("%H:%M")

    for task in items:
        if not task.get("enabled", True):
            continue
        tid = str(task.get("id", ""))
        if not tid or tid in _RUNNING_TASK_IDS:
            continue
        last_ts = float(task.get("last_run_ts") or 0)
        stype = str(task.get("schedule_type") or "interval").lower()

        due = False
        if stype == "daily":
            target_hhmm = str(task.get("daily_time") or "").strip()
            if target_hhmm == hhmm and (now - last_ts) > 90:
                due = True
        else:
            mins = max(1, int(task.get("interval_minutes") or 60))
            if (now - last_ts) >= mins * 60:
                due = True

        if due:
            _RUNNING_TASK_IDS.add(tid)
            log(f"triggering scheduled task '{task.get('name', tid)}'")
            threading.Thread(target=_exec_scheduled_task, args=(dict(task),), daemon=True).start()


def _reported_server_pid(server) -> int | None:
    """PID of the process that actually serves, not the launcher trampoline.

    uv-built venvs put a ~46KB python.exe shim in `.venv/Scripts`, so `Popen.pid`
    is the parent while the real listener is its child. The server writes its own
    PID to the port-specific pid file; trust it only when that PID is alive *and*
    is the current socket owner (a stale file plus PID reuse must not be reported).
    """
    real = _read_pid_file(_server_pid_path(LOGS, PORT))
    if real and pos.pid_exists(real):
        owner = _port_owner_pid(PORT)
        if owner is None or owner == real:
            return real
    return server.pid if server else None


# PIDs this process spawned (the venv trampolines); eviction walks parent chains
# against this set so it never kills an unrelated python service.
_SPAWNED_PIDS: set[int] = set()


def _pid_parent(pid: int) -> int | None:
    """Parent PID via CIM (same session, so readable for our own children)."""
    try:
        out = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"(Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}').ParentProcessId",
            ],
            capture_output=True,
            text=True,
            errors="replace",
            timeout=8,
            creationflags=pos.CREATE_NO_WINDOW,
        ).stdout.strip()
        return int(out) if out.isdigit() else None
    except Exception:
        return None


def _looks_like_our_server(pid: int | None) -> bool:
    """Evidence that `pid` belongs to a server *we* spawned, for eviction.

    The pid file alone is not enough (a new instance deletes it on exit, so an
    orphan looks "foreign"), but "any python on the port" is far too broad - B1
    proved it would kill an unrelated python service. Walk the parent chain until
    a PID we spawned shows up; nothing else is evictable.
    """
    if not pid or not matches_server_process(pid):
        return False
    if _is_own_server_pid(pid):
        return True
    cur = int(pid)
    for _ in range(6):
        cur = _pid_parent(cur)
        if not cur:
            return False
        if cur in _SPAWNED_PIDS:
            return True
    return False


def write_heartbeat(server, tunnel, mode: str, port: int, admin=None, admin_port: int | None = None) -> None:
    try:
        HEARTBEAT.write_text(
            json.dumps(
                {
                    "alive": True,
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                    "server_pid": _reported_server_pid(server),
                    "admin_pid": admin.pid if admin else None,
                    "tunnel_pid": tunnel.pid if tunnel else None,
                    "mode": mode,
                    "port": port,
                    "admin_port": admin_port,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    except OSError:
        pass


def _acquire_instance_lock(path: Path | None = None):
    """Exclusive OS lock so two watchdogs cannot fight over the same port.

    The OS drops the lock when the process dies, so no stale-pid-file cleanup is
    needed. Returns the open handle (keep it alive) or None when already held.
    """
    lock_path = Path(path) if path is not None else (LOGS / "watchdog.lock")
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(lock_path, "a+")
    except OSError:
        return None
    try:
        if pos.IS_WINDOWS:
            import msvcrt

            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return handle
    except OSError:
        handle.close()
        return None


def main() -> int:
    global PORT

    ignore_console_signals()

    instance_lock = _acquire_instance_lock()
    if instance_lock is None:
        log("another watchdog already owns watchdog.lock - exiting instead of racing it")
        return 0

    if WATCHDOG_MEMORY_LIMIT_MB > 0:
        if apply_memory_cap(os.getpid(), WATCHDOG_MEMORY_LIMIT_MB):
            log(f"memory cap: watchdog pid {os.getpid()} limited to {WATCHDOG_MEMORY_LIMIT_MB} MB")
        else:
            log("memory cap: watchdog could not be capped (job nesting refused) - continuing")

    runtime = read_runtime()
    mode = str(runtime.get("mode") or "none").strip().lower()
    expose = str(runtime.get("expose") or "private").strip().lower()
    target = runtime.get("target")
    # Credentials stay out of runtime.json, process arguments and URLs.
    try:
        token = (BASE / "secret-token.txt").read_text(encoding="utf-8-sig").strip()
    except OSError:
        token = ""
    if len(token) < 32 or not token.isascii():
        log("refusing start: run setup to generate an MCP token")
        return 2
    admin_enabled = bool(runtime.get("admin_enabled", True))
    try:
        admin_port = int(runtime.get("admin_port") or 8768)
    except (TypeError, ValueError):
        admin_port = 8768

    try:
        PORT = int(runtime.get("port") or DEFAULT_PORT)
    except (TypeError, ValueError):
        PORT = DEFAULT_PORT

    # `target` is the port the tunnel should forward to.
    if target is None:
        target = PORT
    else:
        try:
            target = int(target)
        except (TypeError, ValueError):
            target = PORT

    try:
        https_port = tsm.validate_https_port(runtime.get("https_port", 443))
    except ValueError:
        https_port = 443
    force_overwrite = bool(runtime.get("force_overwrite", False))

    if admin_port == PORT or admin_port == target:
        log(f"refusing admin start: admin_port ({admin_port}) collides with MCP/tunnel port")
        admin_enabled = False

    if token:
        os.environ["GEMINI_AGENT_TOKEN"] = token

    log(
        f"watchdog starting (mode={mode}, target={target}, port={PORT}, "
        f"https_port={https_port}, force_overwrite={force_overwrite}, "
        f"admin={'127.0.0.1:' + str(admin_port) if admin_enabled else 'off'}, "
        f"token={'yes' if token else 'no'})"
    )
    write_state(
        mode=mode,
        target=target,
        port=PORT,
        https_port=https_port,
        admin_port=admin_port if admin_enabled else None,
        started_at=datetime.now().isoformat(timespec="seconds"),
        watchdog_pid=os.getpid(),
    )

    server: subprocess.Popen | None = None
    admin: subprocess.Popen | None = None
    tunnel: subprocess.Popen | None = None
    server_started_at = 0.0
    server_unhealthy_streak = 0
    spawn_fail_streak = 0
    defer_streak = 0
    # Non-blocking backoff/limit pause: sleep() in this loop stalls the heartbeat,
    # and readers use its age to decide the supervisor itself is dead.
    spawn_pause_until = 0.0
    # Proof of life since the last spawn: a process that has never answered /health
    # must not be allowed to erase older crash counts just because it holds the port.
    server_was_healthy = False
    busy_since = 0.0
    last_busy_note = ""
    last_beat = 0.0
    last_maint = 0.0
    last_sched = 0.0
    ts_retry_after = 0.0

    while not _STOP_REQUESTED:
        try:
            # --- MCP server ---
            if server is None or server.poll() is not None:
                if server is not None:
                    code = server.returncode
                    log(f"MCP server exited (code {code}) - restarting")
                    agent_fault_log.record("agent_exit", pid=server.pid, code=code)
                    release_memory_cap(server.pid)
                    server = None
                    spawn_fail_streak, pause_sec, fail_note = account_spawn_failure(
                        code, spawn_fail_streak
                    )
                    if fail_note == "backoff":
                        spawn_pause_until = time.monotonic() + pause_sec
                        log(f"start failure #{spawn_fail_streak}; backing off {pause_sec:.0f}s")
                    elif fail_note == "limit":
                        spawn_pause_until = time.monotonic() + pause_sec
                        log(f"FATAL: {SPAWN_FAIL_LIMIT} consecutive start failures - pausing restarts for {pause_sec:.0f}s")
                        _mark_restart_limit(f"exit code {code}")
                # Never spawn over a socket someone else still owns: the new instance
                # would exit without ever binding and the log stays empty.
                if time.monotonic() < spawn_pause_until:
                    pass
                elif (not port_bindable(PORT)) and not wait_port_free(PORT, PORT_FREE_WAIT_SEC):
                    owner = _port_owner_pid(PORT)
                    defer_streak += 1
                    log(f"port {PORT} still held (owner PID {owner}); deferring spawn #{defer_streak}")
                    if defer_streak >= 3:
                        # Waiting forever is how the 00:31-00:50 outage never healed,
                        # but only evict a process we can prove is our own server.
                        if _looks_like_our_server(owner):
                            log(f"escalating: terminating our orphaned server PID {owner} on port {PORT}")
                            try:
                                killed, msg = pos.terminate_pid(owner, force=True)
                                if not killed:
                                    log(f"escalation kill of PID {owner} reported failure: {msg}")
                            except Exception as exc:
                                log(f"escalation kill failed: {exc}")
                            wait_port_free(PORT, PORT_FREE_WAIT_SEC)
                        elif owner:
                            log(
                                f"port {PORT} is held by foreign PID {owner} - not touching it; "
                                "backing off 30s (check what else binds this port)"
                            )
                            # Leave a marker: the log line scrolls away, and a foreign
                            # squatter is the one failure the supervisor must not fix
                            # by killing something.
                            try:
                                (LOGS / "PORT_HELD_FOREIGN").write_text(
                                    f"pid={owner} {datetime.now().isoformat(timespec='seconds')}",
                                    encoding="utf-8",
                                )
                            except OSError:
                                pass
                            spawn_pause_until = time.monotonic() + 30.0
                        else:
                            # Not bindable yet no TCP owner (IPv6-only listener or a
                            # netstat parse miss). Spinning every 5s is useless.
                            log(f"port {PORT} is not bindable but no TCP owner was found; backing off 30s")
                            spawn_pause_until = time.monotonic() + 30.0
                        defer_streak = 0
                else:
                    try:
                        server = spawn_server(PORT)
                    except Exception as exc:
                        # A spawn that raises (missing venv python, Popen OSError)
                        # leaves server None, so the exit bookkeeping above never runs
                        # and the loop retried every 5s - the exact ~700 spawns/hour
                        # this backoff exists to stop. Count it like a crash.
                        server = None
                        spawn_fail_streak, pause_sec, fail_note = account_spawn_failure(
                            1, spawn_fail_streak
                        )
                        spawn_pause_until = time.monotonic() + pause_sec
                        if fail_note == "limit":
                            log(f"spawn failed ({exc}); {SPAWN_FAIL_LIMIT} consecutive start failures - pausing {pause_sec:.0f}s")
                            _mark_restart_limit(f"spawn error: {exc}")
                        else:
                            log(f"spawn failed ({exc}); start failure #{spawn_fail_streak}, backing off {pause_sec:.0f}s")
                    else:
                        server_started_at = time.monotonic()
                        server_unhealthy_streak = 0
                        server_was_healthy = False
                        defer_streak = 0
                        busy_since = 0.0
                        last_busy_note = ""
                        # We own the port now, so a foreign-holder marker is stale even
                        # before the first /health probe succeeds (startup can be busy).
                        try:
                            (LOGS / "PORT_HELD_FOREIGN").unlink(missing_ok=True)
                        except OSError:
                            pass
                        last_beat = 0.0  # Refresh PID on the first heartbeat after every spawn.
                        write_state(server_pid=server.pid)
                        time.sleep(2)

            # --- Admin dashboard (localhost only) ---
            if admin_enabled and (admin is None or admin.poll() is not None):
                if admin is not None:
                    log(f"admin dashboard exited (code {admin.returncode}) - restarting")
                admin = spawn_admin(admin_port)
                write_state(admin_pid=admin.pid)
                time.sleep(1)

            # A successful HTTP check already proves TCP connectivity.
            healthy = http_health_alive(PORT)
            tcp_open = healthy or port_alive(PORT)
            # A saturated accept queue makes connect() time out exactly like a closed
            # port; bind() is the discriminating test (B2 harness 2026-12-16). Count
            # "cannot bind" as "someone is listening" so the busy tolerance applies
            # instead of falling onto the 30s closed-port path.
            listening = tcp_open or (not port_bindable(PORT))
            if healthy:
                spawn_fail_streak = 0
                server_was_healthy = True
                # Unlink separately: on Windows one file being held (health-watch
                # reads the marker) raises and would skip the other in a shared try.
                for marker in ("RESTART_LIMIT_HIT", "PORT_HELD_FOREIGN"):
                    try:
                        (LOGS / marker).unlink(missing_ok=True)
                    except OSError:
                        pass
            health_signal, busy_since, busy_note = decide_health_signal(
                tcp_open=listening,
                http_ok=healthy,
                busy_since=busy_since,
                now=time.monotonic(),
            )
            # A process that has already answered /health and then goes busy proves the
            # start succeeded; otherwise four older crashes keep counting against a
            # merely-busy server. The server_was_healthy gate keeps a never-healthy
            # instance (binds and hangs) from erasing real crash history - reviewers
            # disagreed on this, and "proof of having served" resolves both cases.
            if (
                health_signal
                and server is not None
                and server_was_healthy
                and (time.monotonic() - server_started_at) >= 60.0
            ):
                spawn_fail_streak = 0
            if busy_note != last_busy_note:
                last_busy_note = busy_note
                write_state(busy=busy_note)
                if busy_note == "busy":
                    log("server is listening but /health is stalled - assuming a long tool call, not a crash")
                elif busy_note == "wedged":
                    log(f"server /health stalled for over {BUSY_RESTART_SEC:.0f}s - treating as wedged")
                elif busy_note == "closed":
                    busy_since = 0.0
            server_unhealthy_streak, should_restart_wedged, _reason = evaluate_server_health(
                health_signal,
                started_at=server_started_at,
                now=time.monotonic(),
                unhealthy_streak=server_unhealthy_streak,
                grace_sec=RUNTIME_STARTUP_GRACE_SEC,
            )
            if should_restart_wedged and server is not None:
                log(
                    f"MCP server PID {server.pid} failed {server_unhealthy_streak} "
                    "consecutive /health checks - restarting wedged server"
                )
                # Refresh the heartbeat BEFORE the blocking stop: graceful_stop can
                # take ~40s and readers would otherwise see a stale timestamp.
                write_heartbeat(server, tunnel, mode, PORT, admin=admin, admin_port=admin_port if admin_enabled else None)
                stopped = graceful_stop_process(server.pid)
                if stopped:
                    # Confirmed dead, so closing the job cannot kill a live process.
                    release_memory_cap(server.pid)
                if not stopped or not wait_port_free(PORT, PORT_FREE_WAIT_SEC):
                    # Respawn only after the old instance is provably gone, otherwise
                    # each cycle starts a server that can never bind.
                    defer_streak += 1
                    log(
                        f"old instance not gone (stopped={stopped}, "
                        f"owner PID {_port_owner_pid(PORT)}); deferring respawn #{defer_streak}"
                    )
                    if defer_streak >= 3:
                        owner = _port_owner_pid(PORT)
                        if _looks_like_our_server(owner):
                            log(f"escalating: terminating our orphaned server PID {owner} on port {PORT}")
                            try:
                                killed, msg = pos.terminate_pid(owner, force=True)
                                if not killed:
                                    log(f"escalation kill of PID {owner} reported failure: {msg}")
                            except Exception as exc:
                                log(f"escalation kill failed: {exc}")
                            wait_port_free(PORT, PORT_FREE_WAIT_SEC)
                        elif owner:
                            log(f"port {PORT} held by foreign PID {owner} - not touching it")
                            try:
                                (LOGS / "PORT_HELD_FOREIGN").write_text(
                                    f"pid={owner} {datetime.now().isoformat(timespec='seconds')}",
                                    encoding="utf-8",
                                )
                            except OSError:
                                pass
                            spawn_pause_until = time.monotonic() + 30.0
                        else:
                            log(f"port {PORT} is not bindable but no TCP owner was found; backing off 30s")
                            spawn_pause_until = time.monotonic() + 30.0
                        defer_streak = 0
                    server = None
                    tcp_open = port_alive(PORT)
                else:
                    try:
                        server = spawn_server(PORT)
                    except Exception as exc:
                        agent_fault_log.record("server_start_error", kind=type(exc).__name__, source="watchdog")
                        # Same accounting as the crash path: a raising spawn must not
                        # fall through to the bare 5s retry loop.
                        server = None
                        spawn_fail_streak, pause_sec, fail_note = account_spawn_failure(
                            1, spawn_fail_streak
                        )
                        spawn_pause_until = time.monotonic() + pause_sec
                        if fail_note == "limit":
                            log(f"spawn failed ({exc}); {SPAWN_FAIL_LIMIT} consecutive start failures - pausing {pause_sec:.0f}s")
                            _mark_restart_limit(f"spawn error: {exc}")
                        else:
                            log(f"spawn failed ({exc}); start failure #{spawn_fail_streak}, backing off {pause_sec:.0f}s")
                        # The old instance is gone: recompute the port state instead of
                        # keeping the pre-kill True, which would run the tunnel branch
                        # for a port nothing listens on.
                        tcp_open = port_alive(PORT)
                    else:
                        server_started_at = time.monotonic()
                        server_unhealthy_streak = 0
                        server_was_healthy = False
                        defer_streak = 0
                        busy_since = 0.0
                        last_busy_note = ""
                        try:
                            (LOGS / "PORT_HELD_FOREIGN").unlink(missing_ok=True)
                        except OSError:
                            pass
                        last_beat = 0.0  # Refresh PID on the first heartbeat after every spawn.
                        write_state(server_pid=server.pid)
                        time.sleep(2)
                        tcp_open = port_alive(PORT)

            if not tcp_open:
                # Only while a child exists: a paused or deferred spawn has nothing to
                # wait for, and logging it every 5s filled the file with 60 identical
                # lines per backoff window.
                if server is not None:
                    log(f"port not accepting connections yet - waiting (stage={_last_startup_stage()})")
            else:
                # --- tunnel ---
                if mode == "tailscale":
                    if tailscale_funnel_configured(expose, https_port=https_port, target_port=target):
                        ts_retry_after = 0.0
                    elif time.monotonic() >= ts_retry_after:
                        log(f"tailscale {expose} mapping missing on --https={https_port} - checking safety before apply")
                        spawn_tunnel(
                            mode,
                            target,
                            PORT,
                            expose=expose,
                            https_port=https_port,
                            force_overwrite=force_overwrite,
                        )
                        if _LAST_TUNNEL_RESULT and not _LAST_TUNNEL_RESULT.get("ok"):
                            ts_retry_after = time.monotonic() + 60.0
                        else:
                            time.sleep(4)
                elif mode == "cloudflare":
                    if tunnel is None or tunnel.poll() is not None:
                        if tunnel is not None:
                            log(
                                f"cloudflared exited (code {tunnel.returncode}) "
                                "- restarting"
                            )
                        tunnel = spawn_tunnel(mode, target, PORT)
                        if tunnel is not None:
                            write_state(tunnel_pid=tunnel.pid)
                        time.sleep(3)

            # --- heartbeat, maintenance & local scheduler ---
            now = time.time()
            if now - last_beat >= HEARTBEAT_INTERVAL:
                last_beat = now
                write_heartbeat(server, tunnel, mode, PORT, admin=admin, admin_port=admin_port if admin_enabled else None)
            if now - last_maint >= 300:
                last_maint = now
                run_maintenance()
            if now - last_sched >= 30:
                last_sched = now
                run_due_scheduled_tasks()

            time.sleep(5)

        except KeyboardInterrupt:
            log("watchdog interrupted - exiting")
            break
        except Exception as exc:  # pragma: no cover
            log(f"watchdog error: {exc}")
            agent_fault_log.record("watchdog_error", pid=os.getpid(), kind=type(exc).__name__, source="watchdog")
            time.sleep(RESTART_DELAY)

    if _STOP_REQUESTED:
        log("watchdog received stop signal - terminating children")
        for child in (server, admin, tunnel):
            if child is not None and child.poll() is None:
                pos.terminate_pid(child.pid, force=False)
    return 0


if __name__ == "__main__":
    if "--sync-runtime" in sys.argv[1:]:
        sync_runtime_from_config()
        sys.exit(0)
    sys.exit(main())
