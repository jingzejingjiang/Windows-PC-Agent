"""Multi-App External MCP Hub / Bridge (F-603) — Phase 0: Default-Deny Governance.

Reads `mcp_servers.json` in the project root, connects to enabled external MCP
servers (`stdio`, `http`, or `sse`), exposes their tools on `WindowsPCAgent`
under `<server_id>__<tool_name>`, and forwards calls through the same security
policy, rate-limit, approval, and audit pipeline.

Phase 0 changes:
- New servers default to enabled=false (default-deny until explicit admin review)
- External tools registered with tool_registry (risk_tier=MUTATING, scope_kind=EXTERNAL)
- Subprocess env isolation: only explicit server env + safe allowlist (no full os.environ)
- External tool outputs sanitized via security.sanitize_output()
- Access Scope enforcement on external tools
"""

from __future__ import annotations

import asyncio
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from mcp import ClientSession
from mcp.client.sse import sse_client
from mcp.client.stdio import StdioServerParameters, stdio_client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import Tool as MCPTool

import platform_os as pos
import security
import tool_registry as tr

BASE_DIR = Path(__file__).resolve().parent.parent
MCP_SERVERS_FILE = BASE_DIR / "mcp_servers.json"

_ID_RE = re.compile(r"^[a-z0-9_]{2,32}$")
# Serve cached tool lists for up to 5 minutes; after that, return stale data
# immediately and refresh in the background (stale-while-revalidate), so
# tools/list never blocks a new MCP client session on slow external servers.
_CACHE_TTL_SEC = 300.0
_cache_mtime: float = -1.0
_cache_ts: float = 0.0
_cached_tools: list[MCPTool] = []
_refresh_task: "asyncio.Task | None" = None

# Give each MCP session an exclusive HTTP client. Only idle connections can
# cross calls, never MCP session IDs, cookies or changed configuration.
_http_pools = {}


@asynccontextmanager
async def http_pool():
    loop = asyncio.get_running_loop()
    idle = _http_pools[loop] = {}
    try:
        yield
    finally:
        _http_pools.pop(loop, None)
        await asyncio.gather(*(client.aclose() for client in idle.values()), return_exceptions=True)
        idle.clear()


async def _finish_empty_notification(response: httpx.Response):
    # MCP returns immediately on 202. Drain an explicitly empty body so HTTPX
    # can recycle the socket. Never buffer event streams or unknown bodies.
    if (response.status_code == 202 and response.headers.get("content-length") == "0"
            and "transfer-encoding" not in response.headers):
        await response.aread()


@asynccontextmanager
async def _http_lease(server_cfg):
    loop = asyncio.get_running_loop()
    url = str(server_cfg["url"])
    headers = dict(server_cfg.get("headers") or {})
    key = (server_cfg.get("id"), url, tuple(sorted(headers.items())))
    local = urlsplit(url).hostname in ("127.0.0.1", "localhost", "::1")
    idle = _http_pools.get(loop) if local else None
    client = idle.pop(key, None) if idle is not None else None
    if client is None:
        client = httpx.AsyncClient(
            headers=headers, trust_env=not local,
            timeout=httpx.Timeout(30, read=300),
            limits=httpx.Limits(max_keepalive_connections=2, keepalive_expiry=60),
            event_hooks={"response": [_finish_empty_notification]} if local else None,
        )
    try:
        yield client
    except BaseException:
        await client.aclose()
        raise
    else:
        client.cookies.clear()
        if idle is not None and _http_pools.get(loop) is idle and key not in idle:
            idle[key] = client
            if len(idle) > 2:
                await idle.pop(next(iter(idle))).aclose()
        else:
            await client.aclose()


def sanitize_server_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_]+", "_", raw.strip().lower()).strip("_")
    return cleaned[:32]


def load_servers() -> list[dict[str, Any]]:
    data = security._read_json_retry(MCP_SERVERS_FILE, {"servers": []})
    if isinstance(data, dict) and isinstance(data.get("servers"), list):
        return data["servers"]
    return []


def save_servers(servers: list[dict[str, Any]]) -> None:
    global _cache_mtime, _cache_ts
    security._write_json_atomic(MCP_SERVERS_FILE, {"servers": servers})
    _cache_mtime = -1.0
    _cache_ts = 0.0


def validate_server_entry(entry: dict[str, Any]) -> tuple[bool, dict[str, Any] | str]:
    sid = sanitize_server_id(str(entry.get("id") or entry.get("name") or ""))
    if not _ID_RE.match(sid):
        return False, "Server ID must be 2-32 chars (a-z, 0-9, _)."
    name = str(entry.get("name") or sid).strip()
    transport = str(entry.get("transport") or "stdio").strip().lower()
    if transport not in ("stdio", "http", "sse"):
        return False, "transport must be 'stdio', 'http', or 'sse'."

    command = str(entry.get("command") or "").strip()
    args = entry.get("args") or []
    if isinstance(args, str):
        args = [a for a in args.split() if a]
    args = [str(a) for a in args]

    url = str(entry.get("url") or "").strip()
    headers = entry.get("headers") if isinstance(entry.get("headers"), dict) else {}
    env = entry.get("env") if isinstance(entry.get("env"), dict) else {}

    if transport == "stdio" and not command:
        return False, "command is required for stdio transport."
    if transport in ("http", "sse") and not (url.startswith("http://") or url.startswith("https://")):
        return False, "valid http:// or https:// url is required for http/sse transport."

    # Phase 0: Default to enabled=false (default-deny until explicit admin review)
    enabled = bool(entry.get("enabled", False))

    return True, {
        "id": sid,
        "name": name,
        "transport": transport,
        "command": command,
        "args": args,
        "url": url,
        "headers": {str(k): str(v) for k, v in headers.items()},
        "env": {str(k): str(v) for k, v in env.items()},
        "enabled": enabled,
    }


@asynccontextmanager
async def _open_session(server_cfg: dict[str, Any]):
    transport = server_cfg.get("transport", "stdio")
    if transport == "stdio":
        merged_env = pos.filter_subprocess_env(server_cfg.get("env"))
        params = StdioServerParameters(
            command=str(server_cfg["command"]),
            args=[str(a) for a in (server_cfg.get("args") or [])],
            env=merged_env,
        )
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session
    elif transport == "http":
        async with _http_lease(server_cfg) as client:
            async with streamable_http_client(str(server_cfg["url"]), http_client=client) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    yield session
    elif transport == "sse":
        headers = server_cfg.get("headers") or None
        async with sse_client(str(server_cfg["url"]), headers=headers) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                yield session
    else:
        raise ValueError(f"Unsupported transport: {transport}")


async def discover_server_tools(server_cfg: dict[str, Any], timeout: float = 15.0) -> list[MCPTool]:
    sid = str(server_cfg["id"])
    sname = str(server_cfg.get("name") or sid)

    async def _do() -> list[MCPTool]:
        async with _open_session(server_cfg) as session:
            resp = await session.list_tools()
            out: list[MCPTool] = []
            discovered = []
            for t in resp.tools:
                prefixed = f"{sid}__{t.name}"
                desc = f"[{sname}] {t.description or ''}".strip()
                out.append(
                    MCPTool(
                        name=prefixed,
                        title=t.title,
                        description=desc,
                        inputSchema=t.inputSchema,
                        outputSchema=None,
                        annotations=t.annotations,
                    )
                )
                discovered.append({"name": t.name, "description": t.description or "", "inputSchema": t.inputSchema})
            # Register discovered tools with the authoritative registry (default MUTATING, EXTERNAL scope)
            if discovered:
                tr.ToolRegistry.register_external_tools(sid, discovered, enabled=True, server_config=server_cfg)
            return out

    return await asyncio.wait_for(_do(), timeout=timeout)


async def _refresh_tools_cache(mtime: float) -> list[MCPTool]:
    """Discover tools from all enabled servers in parallel and update the cache."""
    global _refresh_task, _cache_mtime, _cache_ts, _cached_tools

    # Phase 0: Default to disabled for security (fail-closed)
    servers = [s for s in await asyncio.to_thread(load_servers) if s.get("enabled", False)]
    if not servers:
        _cache_mtime = mtime
        _cache_ts = time.time()
        _cached_tools = []
        return []

    results = await asyncio.gather(
        *(discover_server_tools(srv, timeout=12.0) for srv in servers),
        return_exceptions=True,
    )
    gathered: list[MCPTool] = []
    for srv, res in zip(servers, results):
        if isinstance(res, BaseException):
            await asyncio.to_thread(security.audit_log, "mcp_bridge_error", f"server={srv.get('id')} err={str(res)[:140]}")
        else:
            gathered.extend(res)

    _cache_mtime = mtime
    _cache_ts = time.time()
    _cached_tools = gathered
    _refresh_task = None
    return list(gathered)


async def list_external_tools(*, force_refresh: bool = False) -> list[MCPTool]:
    """Return prefixed tools from all enabled external MCP servers.

    Fast path: the cache is served for TTL seconds. Once it expires, the stale
    list is returned immediately (never blocking tools/list) and a single
    background refresh is scheduled. Only a completely cold cache blocks.
    """
    global _refresh_task

    try:
        mtime = (await asyncio.to_thread(MCP_SERVERS_FILE.stat)).st_mtime
    except FileNotFoundError:
        mtime = 0.0
    now = time.time()
    fresh = mtime == _cache_mtime and (now - _cache_ts) < _CACHE_TTL_SEC
    if fresh and not force_refresh:
        return list(_cached_tools)

    if _cache_ts > 0 and mtime == _cache_mtime and not force_refresh:
        # Stale-while-revalidate: hand back what we have, refresh off-thread.
        if _refresh_task is None or _refresh_task.done():
            _refresh_task = asyncio.create_task(_refresh_tools_cache(mtime))
        return list(_cached_tools)

    # Cold cache (or config changed): block, but coalesce concurrent callers
    # onto a single discovery pass.
    if _refresh_task is None or _refresh_task.done():
        _refresh_task = asyncio.create_task(_refresh_tools_cache(mtime))
    return list(await _refresh_task)


def parse_external_tool_name(name: str) -> tuple[str, str] | None:
    if "__" not in name:
        return None
    sid, tool_name = name.split("__", 1)
    if not sid or not tool_name:
        return None
    for srv in load_servers():
        if srv.get("id") == sid and srv.get("enabled", False):
            return sid, tool_name
    return None


def _prepare_call(prefixed_name: str, arguments: dict[str, Any]):
    parsed = parse_external_tool_name(prefixed_name)
    if not parsed:
        raise ValueError(f"External MCP server for tool '{prefixed_name}' not found or disabled.")
    sid, real_name = parsed
    srv = next((s for s in load_servers() if s.get("id") == sid and s.get("enabled", False)), None)
    if not srv:
        raise ValueError(f"External MCP server '{sid}' is not enabled.")

    # Phase 0: Enforce Access Scope on external tool call
    scope_ok, scope_msg, _ = security.check_access_scope(prefixed_name, arguments)
    if not scope_ok:
        raise ValueError(scope_msg)

    security.audit_log("external_mcp_call", f"server={sid} tool={real_name}")

    return srv, real_name


async def call_external_tool(prefixed_name: str, arguments: dict[str, Any], timeout: float = 60.0):
    srv, real_name = await asyncio.to_thread(_prepare_call, prefixed_name, arguments)

    async def _do():
        async with _open_session(srv) as session:
            res = await session.call_tool(real_name, arguments or {})
            # Phase 0: Sanitize external tool output
            if hasattr(res, "content"):
                for item in res.content:
                    if hasattr(item, "text") and item.text:
                        item.text = await asyncio.to_thread(security.sanitize_output, item.text)
            return res.content

    return await asyncio.wait_for(_do(), timeout=timeout)


async def test_server_connection(server_cfg: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
    started = time.time()
    try:
        tools = await discover_server_tools(server_cfg, timeout=timeout)
        elapsed_ms = int((time.time() - started) * 1000)
        return {
            "ok": True,
            "elapsed_ms": elapsed_ms,
            "tool_count": len(tools),
            "tools": [t.name for t in tools[:50]],
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
        }
