# Agent MCP Installation Guide

This guide covers installing **Windows PC Agent** from a release zip archive or Git clone, configuring an MCP client/connector, verifying the local health endpoint, and using `@WindowsPCAgent` multi-slot failover.

[README](README.md) · [中文说明](README.zh-CN.md) · [Quick Tunnel demo](AGENT-README.md) · [Third-party notices](THIRD_PARTY_NOTICES.md) · [Security model](SECURITY.md)

## 1. Prerequisites

- **OS:** Windows 10 or Windows 11 (regular user account recommended).
- **Python:** Python 3.12 with `python` available on `PATH` (include Tk if you plan to use `Quick-Tunnel.cmd`).
- **Optional:**
  - **Go 1.23+** — only if compiling the optional `native\pc-lines.exe` helper for large UTF-8 line ranges.
  - **`cloudflared`** — only for the temporary read-only `Quick-Tunnel.cmd` demo (`winget install --id Cloudflare.cloudflared -e`).
  - **Playwright Chromium** — only if using browser tools without an installed Chrome binary (`.\.venv\Scripts\python.exe -m playwright install chromium`).

## 2. Download and Extract the Release Zip

Download `Windows-PC-Agent-<version>.zip` and its matching `.sha256` file from the repository's **Releases** page (or from the **Actions** tab under a CI/Release workflow run's artifacts).

Verify the checksum in PowerShell before extracting:

```powershell
Get-FileHash .\Windows-PC-Agent-<version>.zip -Algorithm SHA256
Get-Content .\Windows-PC-Agent-<version>.zip.sha256
```

Confirm both SHA256 hashes match, then extract to a directory you control (for example, `C:\Tools\Windows-PC-Agent`):

```powershell
Expand-Archive -Path .\Windows-PC-Agent-<version>.zip -DestinationPath C:\Tools\
Set-Location C:\Tools\Windows-PC-Agent
```

Alternatively, clone from source:

```powershell
git clone https://github.com/jingzejingjiang/Windows-PC-Agent.git
Set-Location Windows-PC-Agent
```

## 3. Set Up and Start the Local Server

Review `setup.ps1` and `start.ps1`, then run:

```powershell
.\setup.ps1
.\start.ps1 -Mode none
```

1. Open the local dashboard at `http://127.0.0.1:8768` and sign in with the value in `admin-token.txt`.
2. Add at least one allowed project folder and keep the default policy set to deny.
3. For a safe first check, explicitly allow `read_file`, `list_directory`, and `batch_read`.
4. Never commit, paste, or share `admin-token.txt` or `secret-token.txt`.

## 4. Configure the MCP Client / Connector

Use **Streamable HTTP** transport:

| Setting | Value |
| --- | --- |
| Endpoint URL | `http://127.0.0.1:8767/mcp` (or your protected HTTPS tunnel URL ending in `/mcp` for remote clients) |
| Authentication | Bearer token stored in the client's secret/credential field, copied from `secret-token.txt` |
| Header format (if raw header required) | `Authorization: Bearer <token-from-secret-token.txt>` |

Do **not** reuse `admin-token.txt` for an MCP client; the dashboard token and MCP token are separate.

## 5. Verify Local Health and Service Lifecycle

```powershell
Invoke-RestMethod http://127.0.0.1:8767/health
.\start.ps1 -Status
.\start.ps1 -Doctor
.\start.ps1 -Stop
```

`http://127.0.0.1:8767/health` returns status information on loopback without exposing tokens or project contents.

## 6. Routing Prefix and Multi-Slot Failover (`@WindowsPCAgent` / `@WindowsPCAgent2`–`5`)

When using a client with multiple custom MCP connector slots pointing to this server:

- **Primary slot:** Start the task prompt with `@WindowsPCAgent` so the client attaches the primary connector consistently.
- **Failover slots:** If the primary slot is unreachable, fail over sequentially across `@WindowsPCAgent2`, `@WindowsPCAgent3`, `@WindowsPCAgent4`, and `@WindowsPCAgent5` before reporting a channel failure.

## 7. Security Notes

- The default mode (`-Mode none`) binds only to loopback (`127.0.0.1`).
- Keep the dashboard (`http://127.0.0.1:8768`) private; do not expose it over a public tunnel.
- Never store tokens, private keys, or credentials inside screenshots, chat transcripts, or version control.

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for upstream and dependency credits.
