# Windows PC Agent

A local MCP server for Windows with a browser-based dashboard. Read a group of files in one request, inspect background jobs, or enable desktop tools for a trusted client. The server and dashboard start on loopback. No tunnel is enabled by default.

[中文使用说明](README.zh-CN.md) · [Security model](SECURITY.md) · [MIT license](LICENSE)

This independent distribution builds on [Gemini PC Agent by AmajinXLab](https://github.com/AmajinXLab/gemini-pc-agent/tree/335405f1de34a9959ae267096bbbaa56180b2fa6). It retains the upstream license and Python MCP interface. It adds bounded job history, batched reads, an optional Go file reader, and changes to startup, recovery and local HTTP connection reuse.

## Start on Windows

Use a regular Windows account, Python 3.12 and a directory you control. Review the scripts before running them. Run these commands in PowerShell.

```powershell
git clone https://github.com/jingzejingjiang/Windows-PC-Agent.git
Set-Location Windows-PC-Agent
.\setup.ps1
.\start.ps1 -Mode none
```

Open [the local dashboard](http://127.0.0.1:8768) and sign in with the contents of `admin-token.txt`. Add one project folder to the allowed projects list. Keep the default policy set to deny. For a first read, explicitly allow `read_file`, `list_directory` and `batch_read`. A new installation may return an empty tool list until you grant access.

Configure the MCP client for Streamable HTTP at `http://127.0.0.1:8767/mcp`. Use the client's secret store to supply the contents of `secret-token.txt` as a Bearer token. Never share the dashboard token with an MCP client. The two tokens are independent.

```powershell
Invoke-RestMethod http://127.0.0.1:8767/health
.\start.ps1 -Status
.\start.ps1 -Doctor
.\start.ps1 -Stop
```

The public health response contains only the status. The dashboard stays on loopback. Use a private network if a remote connection is necessary. Tailscale and Cloudflare modes require separate setup. An outbound tunnel can make a loopback service reachable over the Internet. Keep the dashboard private.

Optional browser tools need a compatible browser. The agent tries installed Chrome first. If needed, install the matching Chromium build with `.\.venv\Scripts\python.exe -m playwright install chromium` before enabling browser tools.

## Read several items at once

Pass the following arguments to `batch_read` after replacing the example paths with files in your allowed project.

```json
{
  "items": [
    {"tool":"list_directory", "path":"C:/Projects/demo", "limit":20},
    {"tool":"read_file", "path":"C:/Projects/demo/README.md", "max_bytes":4096}
  ]
}
```

One batch accepts 1–32 reads, with up to four items running concurrently. Results stay in request order. Each item goes through the normal permission, rate limit, approval and audit checks. Inspect `ok`, `error` and `truncated` on individual rows. Each item has a 12-second wait budget. A timeout does not guarantee cancellation of blocking file I/O. Use a separate read when a result is truncated.

The other supported operations are `list_jobs` and `get_job_output`. No writes, shell commands or nested calls are accepted by the batch tool. The Windows build registers 63 built-ins. Permissions, installed dependencies and optional external MCP servers determine what a client actually sees.

## Resource use and recovery

- The supervisor retains the 50 most recently completed jobs in memory by default. Active jobs are tracked separately. Files on disk have their own retention policy.
- The text cache has a 4 MiB string budget. Prefix reads read only the requested portion. Line ranges count through the end of the file to preserve line totals.
- The optional Go helper runs only for large UTF-8 line ranges on Windows. The parent opens the file and passes it through standard input. The helper has no network listener. Python handles unsupported inputs and installations without the helper.
- The loopback HTTP bridge reuses idle connections across isolated MCP sessions. It never automatically retries a tool invocation.
- A supervised restart can interrupt work. The dashboard's `restart_mcp` action requests a graceful shutdown. Wait for health to recover and reconnect the client if needed. Check task status before repeating a write or command. This is the restart behavior covered by the upstream INC-008 regression tests.

## Optional native build

The Python reader works without Go. To build the helper from source, run these commands from the repository root with Go 1.23 or later.

```powershell
go test .\native\lines.go .\native\lines_test.go
go build -trimpath -ldflags "-s -w" -o .\native\pc-lines.exe .\native\lines.go
```

## Verification

Run the following checks from a fresh checkout. Some integration tests start temporary processes or loopback listeners. Tests with explicit live options require a separate disposable instance.

```powershell
.\.venv\Scripts\python.exe tests\test_lean.py
.\.venv\Scripts\python.exe tests\test_completed_jobs.py
.\.venv\Scripts\python.exe tests\test_phase0_security.py
.\.venv\Scripts\python.exe tests\test_restart_resilience.py
```

Windows is the primary tested environment. The upstream Linux scripts are included for compatibility. Linux desktop control, third-party tunnel provisioning and long-duration failover need independent validation.
