"""Windows, Python 3.12 + the public server requirements. No live config or tunnel."""
import argparse
import base64
import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
from zipfile import ZipFile, ZIP_DEFLATED

TASKS = {"orders": "订单汇总.csv", "images": "缺图清单.csv", "stock": "补货清单.csv"}
EXPECTED = [{"orders":1280,"cny":86420},{"missing":3},{"low":7}]
HOST = "127.0.0.1"
def fixture(folder):
    folder.mkdir()
    shutil.copyfile(Path(__file__).with_name("worker.py"), folder/"worker.py")
    with ZipFile(folder/"orders.zip", "x", ZIP_DEFLATED) as orders:
        for i in range(1280):
            sku = f"S{i % 200 + 1:03}"
            paid = (45 + (i // 2 % 9)*5)
            if i % 2:
                paid = 135 - paid
            if i == 1279:
                paid += 20
            orders.writestr(f"{i+1}.csv",f"sku,channel,paid\n{sku},{'ABC'[i%3]},{paid}\n")
    # A tiny valid test PNG serves as a placeholder for each available SKU.
    png = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")
    with (folder/"inventory.csv").open("x",encoding="ascii") as inv, ZipFile(folder/"images.zip","x") as imgs:
        inv.write("sku,initial\n")
        for i in range(1,201):
            inv.write(f"S{i:03},{8+i if i <= 7 else 26+i%9}\n")
            if i not in {12,47,103}:
                imgs.writestr(f"S{i:03}.png", png)

def choose_port():
    with socket.socket() as test:
        test.bind((HOST, 0))
        return test.getsockname()[1]

def rpc(port, token, method, params, seq=1):
    payload = dict(jsonrpc="2.0", method=method, params=params)
    if seq:
        payload["id"] = seq
    headers = {"Accept":"application/json, text/event-stream", "Content-Type":"application/json",
               "MCP-Protocol-Version":"2025-06-18"}
    if token:
        headers["Authorization"] = "Bearer " + token
    conn = HTTPConnection(HOST,port,timeout=50)
    try:
        conn.request("POST","/mcp",json.dumps(payload),headers)
        res = conn.getresponse()
        raw = res.read().decode("utf-8")
        if res.status != (401 if not token else (200 if seq else 202)):
            raise RuntimeError(f"{method}: HTTP {res.status}")
        if not seq or not token:
            return res.status
        if "text/event-stream" in res.getheader("Content-Type",""):
            raw = next(line[5:] for line in raw.splitlines() if line.startswith("data:"))
        body = json.loads(raw)
        if "error" in body or body["id"] != seq:
            raise RuntimeError(f"{method} RPC failure")
        return body["result"]
    finally:
        conn.close()

def run(args):
    parent = args.work.resolve()
    parent.mkdir(parents=True,exist_ok=False)
    server, data = parent/"server", parent/"fixtures"
    server.mkdir()
    fixture(data)
    src = args.repo.resolve()
    digest = hashlib.sha256()
    for path in sorted([*src.glob("*.py"), *src.glob("tools/*.py"), src/"VERSION", src/"config.example.json"]):
        rel = path.relative_to(src)
        dest = server/rel
        dest.parent.mkdir(exist_ok=True)
        raw = path.read_bytes()
        dest.write_bytes(raw)
        digest.update(rel.as_posix().encode()+b"\0"+raw)
    port = choose_port()
    config = json.loads((server/"config.example.json").read_text(encoding="utf-8-sig"))
    config["server"].update(name="Local Demo", port=port, sync_command_soft_timeout=40)
    config["admin"]["enabled"] = False
    config["tunnel"].update(mode="none",target_port=port)
    config["security"].update(default_policy="deny",tool_policy={"run_command":"allow"})
    config["security"]["access_scope"].update(mode="project",allowed_projects=[str(data)])
    (server/"config.json").write_text(json.dumps(config),encoding="utf-8")
    token = secrets.token_urlsafe(48)
    env = {k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","COMSPEC","WINDIR","PATHEXT","SYSTEMDRIVE"}}
    env.update(GEMINI_AGENT_TOKEN=token, TEMP=str(parent), TMP=str(parent), USERPROFILE=str(parent),
               PATH=os.pathsep.join([str(Path(sys.executable).parent), str(Path(os.environ["SystemRoot"])/"System32"), str(Path(os.environ["SystemRoot"])/"System32/WindowsPowerShell/v1.0")]))
    with (parent/"local-server.log").open("xb") as log:
        proc = subprocess.Popen([sys.executable,"-E","-s","-B","server.py",str(port),HOST],cwd=server,
                                env=env,stdout=log,stderr=log)
        try:
            deadline = time.monotonic()+35
            while True:
                if proc.poll() is not None or time.monotonic()>deadline:
                    raise RuntimeError("Server unavailable. Inspect the private local-server.log.")
                try:
                    unauth = rpc(port,None,"tools/list",{})
                    break
                except (OSError,ConnectionError):
                    time.sleep(.08)
            init = rpc(port,token,"initialize",dict(protocolVersion="2025-06-18",capabilities={},
                                                   clientInfo={"name":"Local demo","version":"1"}))
            notice = rpc(port,token,"notifications/initialized",{},None)
            tools = rpc(port,token,"tools/list",{})["tools"]
            if [t["name"] for t in tools] != ["run_command"]:
                raise RuntimeError("Unexpected tools policy")
            def start(task):
                params = dict(name="run_command",arguments=dict(cwd=str(data),shell="cmd",
                              command="python -I -B worker.py "+task, timeout=30))
                request = time.perf_counter_ns()
                value = rpc(port,token,"tools/call",params,10+list(TASKS).index(task))
                response = time.perf_counter_ns()
                msg = value["content"][0]["text"]
                if value.get("isError") or not msg.startswith("exit_code: 0"):
                    raise RuntimeError(f"{task} failed. Inspect local logs.")
                rec = json.loads(msg.split("--- stdout ---")[1].split("--- stderr ---")[0].strip())
                return {"task":task,"csv":TASKS[task],"sent":request,**rec,"received":response,"exit":0}
            utc = datetime.now(timezone.utc).isoformat(timespec="seconds")
            with ThreadPoolExecutor(max_workers=3) as pool:
                rows = list(pool.map(start,TASKS))
        finally:
            if proc.poll() is None:
                pid = int((server/"logs/server.pid").read_text(encoding="ascii"))
                (server/f"logs/.graceful-stop-{pid}").touch(exist_ok=False)
                try:
                    proc.wait(16)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait(5)
    if proc.returncode != 0 or [row["metrics"] for row in rows] != EXPECTED:
        raise RuntimeError("Server exit or result mismatch")
    base = min(r["sent"] for r in rows)
    for r in rows:
        for field in ("sent","start","end","received"):
            r[field+"_ms"] = round((r.pop(field)-base)/1e6,3)
        if not (r["sent_ms"] <= r["start_ms"] < r["end_ms"] <= r["received_ms"]):
            raise RuntimeError("Clock mismatch")
    overlap = round(min(r["end_ms"] for r in rows)-max(r["start_ms"] for r in rows),3)
    receipt = dict(utc=utc, synthetic=True, source_sha256=digest.hexdigest(),
                   transport="loopback MCP Streamable HTTP",unauthenticated=unauth,
                   protocol=init["protocolVersion"],initialized=notice,tool="run_command",
                   calls=rows,overlap_ms=max(0,overlap),wall_ms=max(r["received_ms"] for r in rows),server_exit=proc.returncode)
    if overlap <= 0:
        print("Workers did not all overlap in this run.",file=sys.stderr)
    def read(task):
        with (data/TASKS[task]).open(encoding="utf-8-sig") as file:
            return list(csv.reader(file))[1:]
    if (read("orders")[-1]!=["合计","1280","86420"] or [r[0] for r in read("images")]!=["S012","S047","S103"]
        or read("stock")!=[[f"S{i:03}",str(1+i),str(9-i)] for i in range(1,8)]):
        raise RuntimeError("CSV verification failed")
    args.out.mkdir(parents=True,exist_ok=False)
    for csvname in TASKS.values():
        shutil.copyfile(data/csvname,args.out/csvname)
    summary = json.dumps(receipt,ensure_ascii=False,indent=2)
    (args.out/"evidence.json").write_text(summary+"\n",encoding="utf-8")
    print(json.dumps(receipt,indent=2))

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    for flag in ("repo","work","out"):
        parser.add_argument("--"+flag,required=True,type=Path)
    run(parser.parse_args())
