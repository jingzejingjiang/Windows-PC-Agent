"""Batch independent reads through the normal, policy-checked dispatcher."""
from __future__ import annotations

import asyncio
import json
from typing import Literal

import anyio
from mcp.types import ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field

import security


class ReadItem(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    tool: Literal["read_file", "list_directory", "get_job_output", "list_jobs"]
    path: str | None = Field(default=None, max_length=4096)
    max_bytes: int = Field(default=4096, ge=1, le=16384)
    limit: int = Field(default=50, ge=1, le=200)
    job_id: str | None = Field(default=None, max_length=128)
    tail_lines: int = Field(default=40, ge=1, le=100)

    def arguments(self):
        if self.tool in ("read_file", "list_directory"):
            if not self.path:
                raise ValueError("path required")
            if self.tool == "read_file":
                return {"path": self.path, "max_bytes": self.max_bytes}
            return {"path": self.path, "limit": self.limit}
        if self.tool == "get_job_output":
            if not self.job_id:
                raise ValueError("job_id required")
            return {"job_id": self.job_id, "tail_lines": self.tail_lines}
        return {}


def register(mcp):
    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False,
                                         idempotentHint=True, openWorldHint=False),
              structured_output=False)
    async def batch_read(items: list[ReadItem]) -> str:
        """Read 1-32 independent items in one round trip. Prefer this over repeated reads.

        Send items like [{"tool":"read_file","path":"...","max_bytes":4096},
        {"tool":"list_directory","path":"..."},{"tool":"list_jobs"},
        {"tool":"get_job_output","job_id":"..."}]. Results preserve order.
        No shell commands, writes or nested batches. Each item uses its own policy
        and rate limit. Output is capped per item. Use a single read for more.
        """
        if not 1 <= len(items) <= 32:
            raise ValueError("expected 1 to 32 items")
        # FastMCP versions may pass validated nested models or dictionaries.
        requests = [ReadItem.model_validate(it) for it in items]
        slots = asyncio.Semaphore(4)
        cap = min(16384, 65536 // len(requests))

        async def run(index, item):
            row = {"index": index, "tool": item.tool, "ok": False}
            async with slots:
                try:
                    args = item.arguments()
                    result = await asyncio.wait_for(mcp.call_tool(item.tool, args), timeout=12)
                    if isinstance(result, dict):
                        row["approval"] = result
                    else:
                        text = "".join(part.text for part in result if part.type == "text")
                        row.update(ok=not text.startswith("ERROR:"), text=text[:cap],
                                   truncated=len(text) > cap or text.endswith(" [truncated]"))
                except asyncio.TimeoutError:
                    row["error"] = "timeout"
                except Exception as exc:
                    row["error"] = security.sanitize_output(str(exc)[:240])
                await anyio.to_thread.run_sync(
                    security.audit_log, "batch_read",
                    f"index={index} tool={item.tool} ok={row['ok']}",
                )
                return row

        rows = await asyncio.gather(*(run(i, it) for i, it in enumerate(requests)))
        return json.dumps(rows, ensure_ascii=False, separators=(",", ":"))
