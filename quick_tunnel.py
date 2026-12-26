"""One foreground, read-only Windows PC Agent demo. No persistent configuration."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager

import platform_os as pos

ROOT = Path(__file__).resolve().parent
DEMO = ROOT / "demo-orders"
TOOLS = {"batch_read", "read_file", "list_directory"}
TITLE = "Windows PC Agent · Quick Tunnel"
HOST = re.compile(r"https://([a-z0-9-]{1,63}\.trycloudflare\.com)(?=\s|$)")


def prepare(folder: Path, runtime: Path, port: int) -> None:
    folder = folder.resolve(strict=True)
    if (not folder.is_dir() or folder == folder.parent or ROOT.is_relative_to(folder)
            or (folder.is_relative_to(ROOT) and folder != DEMO.resolve())
            or folder == Path.home() or str(folder).startswith("\\\\")):
        raise ValueError("请选择单独的本地演示目录，避免共享个人目录或整个项目。")
    # Never copy an existing profile, logs, memory, external servers or credentials.
    (runtime / "tools").mkdir()
    for source in (*ROOT.glob("*.py"), *(ROOT / "tools").glob("*.py"), ROOT / "VERSION"):
        shutil.copyfile(source, runtime / source.relative_to(ROOT))
    config = {
        "version": 2,
        "server": {"port": port, "name": "Windows PC Agent", "stateless_http": True},
        "admin": {"enabled": False},
        "security": {
            "default_policy": "deny", "active_profile": "read_only",
            "tool_policy": {tool: "allow" for tool in TOOLS},
            "path_allowlist": [str(folder)],
            "access_scope": {"mode": "project", "allowed_projects": [str(folder)]},
        },
        "features": {"scheduled_tasks": False, "clipboard_history": False},
    }
    (runtime / "config.json").write_text(json.dumps(config), encoding="utf-8")


def rpc(conn, token="", method="tools/list", params=None):
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    try:
        conn.request("POST", "/mcp", body, headers)
        res = conn.getresponse()
        if not token:
            return res.status
        if res.status != 200 or res.headers.get_content_type() != "application/json":
            raise RuntimeError("本地 MCP 没有返回 JSON。")
        return json.loads(res.read())["result"]
    finally:
        conn.close()


def verify_local(port, token):
    def local():
        return http.client.HTTPConnection("127.0.0.1", port, timeout=4)

    if rpc(local()) != 401:
        raise RuntimeError("MCP 匿名访问未被拒绝，已停止。")
    result = rpc(local(), token)
    if {tool["name"] for tool in result["tools"]} != TOOLS:
        raise RuntimeError("只读工具检查失败，已停止。")
    return True


def wait_for(children, check, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(child.poll() is not None for child in children):
            raise RuntimeError("本地服务或 cloudflared 已退出，请检查安装和网络。")
        try:
            value = check()
            if value:
                return value
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.5)
    raise RuntimeError("连接超时，请检查本机环境和 Cloudflare 网络连接。")


def verify_remote(log):
    match = HOST.search(log.read_text(encoding="utf-8", errors="replace"))
    if match:
        # A fresh URL must reach an authenticated endpoint. Never send a secret
        # to a hostname parsed from logs, or follow a redirect.
        host = match.group(1)
        if rpc(http.client.HTTPSConnection(host, timeout=4)) == 401:
            return f"https://{host}/mcp"


@contextmanager
def children_in_job():
    """Keep our children together even if the user closes the console."""
    import win32api
    import win32con
    import win32job

    job = win32job.CreateJobObject(None, "PCDemo-" + secrets.token_hex(16))
    kind = win32job.JobObjectExtendedLimitInformation
    limits = win32job.QueryInformationJobObject(job, kind)
    limits["BasicLimitInformation"]["LimitFlags"] |= win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    win32job.SetInformationJobObject(job, kind, limits)
    children = []

    def launch(args, runtime, log, env):
        with log.open("wb") as output:
            proc = subprocess.Popen(args, cwd=runtime, env=env, stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.STDOUT,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
        children.append(proc)
        handle = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE,
                                      False, proc.pid)
        try:
            win32job.AssignProcessToJobObject(job, handle)
        finally:
            handle.Close()

    try:
        yield children, launch
    finally:
        win32job.TerminateJobObject(job, 1)
        # The venv launcher can exit before the actual server has released its files.
        for _ in range(100):
            if not win32job.QueryInformationJobObject(job, win32job.JobObjectBasicAccountingInformation)["ActiveProcesses"]:
                break
            time.sleep(0.05)
        job.Close()
        for proc in reversed(children):
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=8)


def run_session(folder, executable, show):
    logs = ROOT / "logs"
    logs.mkdir(exist_ok=True)
    token = secrets.token_urlsafe(32)
    with tempfile.TemporaryDirectory(prefix="demo-", dir=logs) as temp, children_in_job() as (procs, launch):
        runtime = Path(temp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        prepare(folder, runtime, port)
        env = pos.filter_subprocess_env()
        env.pop("PYTHONPATH", None)
        launch([sys.executable, "-B", "-E", "-s", "server.py", str(port), "127.0.0.1"],
               runtime, runtime / "server.log",
               dict(env, GEMINI_AGENT_TOKEN=token, PC_AGENT_DEMO="1", PC_AGENT_QUICK_TUNNEL="1"))
        wait_for(procs, lambda: verify_local(port, token))
        tunnel = runtime / "tunnel.log"
        launch([executable, "tunnel", "--no-autoupdate", "--url", f"http://127.0.0.1:{port}"],
               runtime, tunnel, dict(env, HOME=temp, USERPROFILE=temp))
        url = wait_for(procs, lambda: verify_remote(tunnel))
        show(url, token, procs)


def main():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.withdraw()
    root.title(TITLE)
    executable = pos.find_binary("cloudflared.exe", (
        r"C:\Program Files (x86)\cloudflared\cloudflared.exe",
        r"C:\Program Files\cloudflared\cloudflared.exe",
    ))
    if not executable:
        messagebox.showerror(TITLE, "请先安装 cloudflared，重新打开启动器。\n"
                                   "winget install --id Cloudflare.cloudflared -e")
        return 1
    selected = filedialog.askdirectory(title="选择只读目录，推荐示例 demo-orders",
                                       initialdir=DEMO, mustexist=True)
    if not selected:
        return 0
    folder = Path(selected).resolve()
    if not messagebox.askokcancel(TITLE, f"通过 Cloudflare 创建临时公网入口？\n\n{folder}\n\n"
                                 "持有临时令牌的人可以列出并读取这个目录下的文件。"
                                 "请只选无敏感信息的演示目录。关闭窗口即停止。", default="cancel"):
        return 0

    def show(url, token, procs):
        panel = ttk.Frame(root, padding=24)
        panel.pack()
        ttk.Label(panel, text="只读演示已连接  ·  Streamable HTTP", font=("Segoe UI", 13)).pack(anchor="w")
        for label, value, mask in (("MCP 地址", url, ""), ("临时 Bearer 令牌，仅填入客户端凭据栏", token, "*")):
            ttk.Label(panel, text=label).pack(anchor="w", pady=(14, 4))
            entry = ttk.Entry(panel, width=76, show=mask)
            entry.insert(0, value)
            entry.configure(state="readonly")
            entry.pack()

        def toggle():
            entry.configure(show="" if entry.cget("show") else "*")

        ttk.Button(panel, text="显示 / 隐藏令牌", command=toggle).pack(anchor="w", pady=6)
        ttk.Button(panel, text="停止演示并关闭  ↵", command=root.destroy).pack(pady=(12, 0))
        root.bind("<Return>", lambda event: root.destroy())

        def monitor():
            if any(p.poll() is not None for p in procs):
                root.destroy()
            else:
                root.after(1000, monitor)

        root.deiconify()
        root.after(1000, monitor)
        root.mainloop()

    print("Starting read-only demo and checking the temporary endpoint...")
    try:
        run_session(folder, executable, show)
    except Exception as exc:
        messagebox.showerror(TITLE, f"演示已停止。\n{exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
