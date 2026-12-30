# Third-Party Notices

This distribution (`Windows PC Agent`) is licensed under the [MIT License](LICENSE). It builds on upstream open-source software and depends on the third-party libraries and optional tools listed below.

## Upstream Project

| Project | Repository | License | Notes |
| --- | --- | --- | --- |
| Gemini PC Agent | https://github.com/AmajinXLab/gemini-pc-agent (commit `335405f1de34a9959ae267096bbbaa56180b2fa6`) | MIT | Base MCP server, dashboard, security model, and Python tooling |

## Direct Python Dependencies (`requirements.txt`)

| Package | Version | License | Role in this repo |
| --- | --- | --- | --- |
| `mcp` | `1.30.0` | MIT | Model Context Protocol Python SDK (Streamable HTTP & tool decorators) |
| `uvicorn` | `0.55.0` | BSD-3-Clause | ASGI server hosting the MCP and dashboard apps |
| `starlette` | `1.10.0` | BSD-3-Clause | HTTP routing, middleware, and ASGI framework |
| `sse-starlette` | `3.7.1` | BSD-3-Clause | Server-Sent Events support for Starlette |
| `PyJWT` | `2.15.1` | MIT | JSON Web Token encoding/decoding |
| `cryptography` | `50.0.2` | Apache-2.0 / BSD-3-Clause | Cryptographic primitives |
| `pyautogui` | `0.9.54` | BSD-3-Clause | Optional desktop GUI automation |
| `PyGetWindow` | `0.0.9` (Windows) | BSD-3-Clause | Window enumeration and control on Windows |
| `pyperclip` | `1.11.0` | BSD-3-Clause | Clipboard read/write helpers |
| `pillow` | `13.0.0` | MIT-CMU | Image capture and resizing |
| `playwright` | `1.65.3` | Apache-2.0 | Optional browser automation |
| `pywin32` | `312` (Windows) | PSF-2.0 | Windows API bindings (`win32api`, `win32con`, `win32job`, `win32security`, `win32ts`) |

## Directly Imported Transitive / Optional Python Packages

These packages are imported directly in repository modules and installed transitively (e.g., via `mcp`/`playwright`) or optionally when available:

- `anyio` (MIT) — async task/stream primitives
- `httpx` (BSD-3-Clause) — loopback HTTP client reuse
- `pydantic` (MIT) — structured schema/validation models
- `psutil` (BSD-3-Clause) — optional process inspection

## Native Helper (`native/lines.go`)

The optional Windows UTF-8 line-range helper uses only the **Go standard library** (`bufio`, `bytes`, `fmt`, `io`, `os`, `strconv`, `unicode/utf8`) with no external Go module dependencies.

## Optional External Tools (Not Bundled)

- **Cloudflare Tunnel (`cloudflared`)** — https://github.com/cloudflare/cloudflared (Apache-2.0), used only if running `Quick-Tunnel.cmd` or `-Mode cloudflare`.
- **Tailscale** — https://tailscale.com/ (BSD-3-Clause client), used only if configuring `-Mode tailscale`.
- **Playwright Chromium** — optional browser binary downloaded separately via `python -m playwright install chromium`.

## CI / Release GitHub Actions

- `actions/checkout@v4` (MIT)
- `actions/setup-python@v5` (MIT)
- `actions/setup-go@v5` (MIT)
- `actions/upload-artifact@v4` (MIT)
- `softprops/action-gh-release@v2` (MIT)

Please refer to each project's official repository or installed package metadata for full license texts.
