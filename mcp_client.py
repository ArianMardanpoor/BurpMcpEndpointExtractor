"""MCP client: connects to Burp's MCP server (HTTP+SSE) and pulls history.

Uses the official SDK transports exactly as required:
    from mcp.client.sse import sse_client
    from mcp import ClientSession

The official PortSwigger extension serves the legacy SSE transport at the
root path (``http://127.0.0.1:9876/``) with streamable HTTP at ``/mcp``;
older docs and most examples use ``/sse``. ``normalize_url`` maps whatever
the user passes to a working endpoint by trying, in order:
the URL as given -> ``/sse`` -> ``/`` (root). Connection errors are retried
with exponential backoff (``max_retries``), and every fetched page is cached
to ``cache/page_{offset}_{count}.json`` so interrupted runs resume.

The client never sends requests to the target application: the only tools
ever invoked are history/lookup tools (read-only by construction).
"""

from __future__ import annotations

import asyncio
import json
import os
import random
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from mcp import ClientSession
from mcp.client.sse import sse_client

#: Tool-name candidates for the proxy HTTP history, most likely first.
HISTORY_TOOL_CANDIDATES = [
    "get_proxy_http_history",
    "get_http_history",
    "get_proxy_history",
    "proxy_http_history",
    "get_proxy_http_history_regex",
    "burp_get_proxy_http_history",
]

#: Sentinels that mean "no more items" for a page result.
END_TEXTS = {
    "reached end of items",
    "no items found",
    "no results",
    "end of items",
}


@dataclass
class PullStats:
    pages_fetched: int = 0
    pages_cached_hits: int = 0
    pages_failed: int = 0
    retries_used: int = 0
    items: int = 0
    tool_name: str = ""
    endpoint_used: str = ""


@dataclass
class PageResult:
    text: str = ""
    items: list[dict[str, Any]] = field(default_factory=list)
    from_cache: bool = False
    is_end: bool = False
    offset: int = 0
    count: int = 0


class McpHistoryClient:
    """Pulls proxy HTTP history pages from Burp's MCP server."""

    def __init__(
        self,
        url: str,
        page_size: int = 25,
        max_retries: int = 3,
        cache_dir: str | os.PathLike = "./cache",
        read_timeout: float = 120.0,
        connect_timeout: float = 10.0,
        progress: Callable[..., None] | None = print,
    ) -> None:
        self.url = url
        self.page_size = page_size
        self.max_retries = max(0, max_retries)
        self.cache_dir = Path(cache_dir)
        self.read_timeout = read_timeout
        self.connect_timeout = connect_timeout
        self.progress = progress or (lambda *a, **k: None)
        self.stats = PullStats()

    # -- URL handling -----------------------------------------------------

    @staticmethod
    def candidate_urls(url: str) -> list[str]:
        """URL variants to try: as-given, /sse, root. Deduped, order kept."""
        raw = (url or "").strip()
        if not raw:
            raw = "http://127.0.0.1:9876/sse"
        if not raw.startswith(("http://", "https://")):
            raw = "http://" + raw
        # strip path/query/fragment to get the base
        from urllib.parse import urlsplit

        parts = urlsplit(raw)
        base = f"{parts.scheme}://{parts.netloc}"
        given = raw.rstrip("/")
        candidates = [given, base + "/sse", base + "/", base + "/mcp"]
        seen: list[str] = []
        for c in candidates:
            if c not in seen:
                seen.append(c)
        return seen

    # -- page cache ---------------------------------------------------------

    def page_path(self, offset: int, count: int) -> Path:
        return self.cache_dir / f"page_{offset}_{count}.json"

    def load_cached_page(self, offset: int, count: int) -> Optional[str]:
        p = self.page_path(offset, count)
        if not p.exists():
            return None
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            # cache format: {"tool": ..., "arguments": ..., "result_text": ...}
            return data.get("result_text", "")
        except (json.JSONDecodeError, OSError):
            return None

    def save_cached_page(self, offset: int, count: int, tool: str, arguments: dict, text: str) -> None:
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        p = self.page_path(offset, count)
        payload = {
            "tool": tool,
            "arguments": arguments,
            "result_text": text,
        }
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
        tmp.replace(p)

    # -- session helpers ----------------------------------------------------

    async def _connect(self, url: str, timeout: float):
        """Open an SSE client session; yields (session, transport_cm)."""
        # sse_client yields (read_stream, write_stream, get_session_id) - we
        # wrap it together with ClientSession and return the async context
        # managers so the caller can exit them in reverse order.
        transport = sse_client(
            url=url,
            timeout=self.connect_timeout,
            sse_read_timeout=self.read_timeout,
        )
        streams = await transport.__aenter__()
        from datetime import timedelta

        session = ClientSession(
            *streams[:2],
            read_timeout_seconds=timedelta(seconds=self.read_timeout),
        )
        await session.__aenter__()
        await session.initialize()  # MCP handshake: required before any call
        return session, transport

    @staticmethod
    async def _disconnect(session: ClientSession, transport) -> None:
        try:
            await session.__aexit__(None, None, None)
        finally:
            await transport.__aexit__(None, None, None)

    async def open_session(self, url: Optional[str] = None, timeout: Optional[float] = None):
        """Context-manager style is awkward across variants; this returns an
        initialized (session, transport) pair for ``url``."""
        return await self._connect(url or self.url, timeout or self.connect_timeout)

    # -- tool discovery -------------------------------------------------------

    async def list_tools(self, session: ClientSession) -> list[str]:
        resp = await session.list_tools()
        return [t.name for t in resp.tools]

    @staticmethod
    def pick_history_tool(tool_names: list[str]) -> tuple[Optional[str], list[str]]:
        """Best history tool name from ``list_tools`` output.

        Returns (chosen, candidates_seen). Preference: exact candidates first
        (in HISTORY_TOOL_CANDIDATES order), then any name containing
        'proxy' + 'history', then any 'history'.
        """
        lower = [t.lower() for t in tool_names]
        for want in HISTORY_TOOL_CANDIDATES:
            if want in lower:
                idx = lower.index(want)
                return tool_names[idx], [tool_names[idx]]
        fuzzy: list[str] = []
        for t, tl in zip(tool_names, lower):
            if "history" in tl and ("proxy" in tl or "http" in tl):
                fuzzy.append(t)
        if fuzzy:
            return fuzzy[0], fuzzy
        hist = [t for t, tl in zip(tool_names, lower) if "history" in tl]
        if hist:
            return hist[0], hist
        return None, []

    # -- pulling ------------------------------------------------------------

    @staticmethod
    def _is_end_text(text: str) -> bool:
        s = (text or "").strip().rstrip(".").lower()
        if s in END_TEXTS:
            return True
        # access-denied style sentinels (data-access gate in the extension)
        if s in {"access denied", "mcp history access denied"}:
            return True
        return False

    async def fetch_page_with_retry(
        self,
        session: ClientSession,
        tool: str,
        offset: int,
        count: int,
    ) -> Optional[str]:
        """Call the history tool for one page; exponential backoff on errors.

        Returns the raw result text, or None if all retries failed.
        """
        args = {"count": count, "offset": offset}
        delay = 1.0
        last_err: Optional[Exception] = None
        for attempt in range(self.max_retries + 1):
            try:
                result = await session.call_tool(tool, args)
                # SDK 1.x: CallToolResult with .content list of TextContent
                texts: list[str] = []
                for block in (getattr(result, "content", None) or []):
                    t = getattr(block, "text", None)
                    if t is not None:
                        texts.append(t)
                    elif isinstance(block, dict):
                        t = block.get("text")
                        if isinstance(t, str):
                            texts.append(t)
                if not texts and isinstance(result, dict):
                    t = result.get("text")
                    if isinstance(t, str):
                        texts.append(t)
                return "\n".join(texts)
            except Exception as e:  # timeout / protocol / transport errors
                last_err = e
                self.stats.retries_used += 1
                if attempt >= self.max_retries:
                    break
                sleep_for = delay + random.uniform(0, 0.3)
                self.progress(f"[retry] {tool} offset={offset} attempt {attempt + 1} failed: {e}; sleeping {sleep_for:.1f}s")
                await asyncio.sleep(sleep_for)
                delay = min(delay * 2, 30.0)
        if last_err is not None:
            self.progress(f"[error] page offset={offset} failed after {self.max_retries + 1} attempts: {last_err}")
        self.stats.pages_failed += 1
        return None

    async def pull_history(
        self,
        tool_override: Optional[str] = None,
        resume: bool = True,
        stop_after_empty: bool = True,
    ) -> list[dict[str, Any]]:
        """Pull the full history, page by page, with caching + resume.

        Returns the list of raw history-item dicts (parser handles them).
        ``stop_after_empty``: stop when a page returns fewer items than
        requested or an empty/sentinel page (end of history).
        """
        # try URL variants until one connects
        last_connect_error: Optional[Exception] = None
        for url in self.candidate_urls(self.url):
            try:
                session, transport = await self._connect(url, self.connect_timeout)
            except Exception as e:
                last_connect_error = e
                self.progress(f"[connect] {url} failed: {e}")
                continue
            try:
                self.stats.endpoint_used = url
                return await self._pull_with_session(session, tool_override, resume, stop_after_empty)
            finally:
                await self._disconnect(session, transport)
        raise ConnectionError(
            f"could not connect to Burp MCP server (tried {self.candidate_urls(self.url)}): {last_connect_error}"
        )

    async def _pull_with_session(
        self,
        session: ClientSession,
        tool_override: Optional[str],
        resume: bool,
        stop_after_empty: bool,
    ) -> list[dict[str, Any]]:
        from .parser import parse_tool_output, is_end_sentinel

        tools = await self.list_tools(session)
        self.progress(f"[tools] available: {', '.join(tools) if tools else '(none)'}")
        tool = tool_override or self.pick_history_tool(tools)[0]
        if not tool:
            raise RuntimeError(
                "no proxy-history tool found in list_tools(); run with --list-tools "
                "to see names, or pass --history-tool explicitly"
            )
        self.stats.tool_name = tool
        self.progress(f"[pull] using tool {tool!r} page_size={self.page_size} resume={resume}")

        all_items: list[dict[str, Any]] = []
        offset = 0
        while True:
            count = self.page_size
            # resume: reuse cached page if present
            cached: Optional[str] = None
            if resume:
                cached = self.load_cached_page(offset, count)
            if cached is not None:
                self.stats.pages_cached_hits += 1
                text = cached
                self.progress(f"[page] offset={offset} count={count} (cache hit)")
            else:
                text = await self.fetch_page_with_retry(session, tool, offset, count)
                if text is None:
                    # all retries failed: if we have anything, stop gracefully;
                    # else propagate so the caller knows the pull is incomplete
                    if all_items:
                        self.progress(f"[stop] giving up at offset={offset} after retries; {len(all_items)} items kept")
                        break
                    raise RuntimeError(f"first page (offset={offset}) failed after {self.max_retries + 1} attempts")
                self.save_cached_page(offset, count, tool, {"count": count, "offset": offset}, text)
                self.stats.pages_fetched += 1
                self.progress(f"[page] offset={offset} count={count} fetched ({len(text)} chars)")

            if self._is_end_text(text) or is_end_sentinel(text):
                self.progress(f"[page] offset={offset} end sentinel")
                break

            items = parse_tool_output(text)
            if not items:
                # empty page => end of history
                self.progress(f"[page] offset={offset} no items parsed -> end")
                break
            all_items.extend(items)
            self.stats.items = len(all_items)
            if stop_after_empty and len(items) < count:
                self.progress(f"[page] offset={offset} short page ({len(items)} < {count}) -> end")
                break
            offset += count
        return all_items

    # -- non-async entry -----------------------------------------------------

    def run_pull(self, tool_override: Optional[str] = None, resume: bool = True) -> list[dict[str, Any]]:
        """Sync wrapper around ``pull_history`` (runs the event loop)."""
        return asyncio.run(self.pull_history(tool_override=tool_override, resume=resume))
