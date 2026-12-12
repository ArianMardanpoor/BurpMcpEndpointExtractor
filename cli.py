"""CLI entry point: pulls Burp proxy history via MCP and exports endpoint data.

Pipeline (no LLM in the loop - deterministic code only):
connect (SSE) -> list_tools (printed for verification) -> pull pages with
retry/resume -> parse defensively -> redact -> normalize/dedup -> scope ->
categorize -> priority -> write endpoints.md / endpoints.json / raw_urls.txt.

Only read-only MCP tools are ever called; the target application receives
no traffic from this tool.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import __version__
from .categorizer import Categorizer, categorize_all
from .mcp_client import McpHistoryClient, HISTORY_TOOL_CANDIDATES
from .models import CapturedExchange, RawHistoryItem
from .normalizer import (
    DEFAULT_AUTH_INDICATORS,
    EndpointAccumulator,
    parse_raw_item,
)
from .parser import is_end_sentinel, items_to_raw, parse_tool_output
from . import redact as redact_mod
from .report import ReportPaths, apply_priority, write_outputs, write_raw_cache
from .scope import ScopeConfig, apply_scope

DEFAULT_MCP_URL = "http://127.0.0.1:9876/sse"
ENV_URL_VAR = "BURP_MCP_URL"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="burp-mcp-endpoint-export",
        description="Export Burp Suite proxy HTTP history (via Burp's MCP server) "
        "as structured, categorized endpoint data. Read-only: never sends "
        "requests to the target application.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    conn = p.add_argument_group("connection")
    conn.add_argument(
        "--mcp-url",
        default=None,
        metavar="URL",
        help=f"MCP server URL (default {DEFAULT_MCP_URL}; env {ENV_URL_VAR}). "
        "Connection tries the given URL, then /sse, / and /mcp on the same host.",
    )
    conn.add_argument(
        "--history-tool",
        default=None,
        metavar="NAME",
        help="override auto-detected history tool name "
        f"(default: auto-detect, tries {', '.join(HISTORY_TOOL_CANDIDATES[:3])}, ...)",
    )
    conn.add_argument("--list-tools", action="store_true", help="connect, print tool names, and exit")
    conn.add_argument("--from-cache", action="store_true",
                       help="skip MCP entirely; rebuild outputs from existing page cache")

    pull = p.add_argument_group("pulling")
    pull.add_argument("--page-size", type=int, default=25, metavar="N",
                      help="history items per tool call (default 25; small pages avoid timeouts)")
    pull.add_argument("--max-retries", type=int, default=3, metavar="N",
                      help="retries per page with exponential backoff (default 3)")
    pull.add_argument("--read-timeout", type=float, default=120.0, metavar="SEC",
                      help="SSE read timeout for tool calls (default 120s)")
    pull.add_argument("--resume", action="store_true", default=True,
                       help="reuse cached pages (default)")
    pull.add_argument("--fresh", action="store_true",
                       help="ignore the page cache and refetch everything (deletes nothing)")

    scope_g = p.add_argument_group("scope & categories")
    scope_g.add_argument("--scope-file", default=None, metavar="FILE",
                          help="YAML with in_scope/unverified host patterns")
    scope_g.add_argument("--categories-file", default=None, metavar="FILE",
                          help="YAML with category rules (defaults to built-in rules; "
                          "a categories.yaml next to the tool is used if present)")
    scope_g.add_argument("--include-out-of-scope", action="store_true",
                          help="keep out-of-scope hosts in the outputs (excluded by default)")
    scope_g.add_argument("--auth-indicators", default=None, metavar="LIST",
                          help="comma-separated header/cookie/param names that count as "
                          "session/auth indicators (default set in code)")

    out = p.add_argument_group("output")
    out.add_argument("--output-dir", default="./output", metavar="DIR",
                     help="directory for endpoints.md/json + raw_urls.txt (default ./output)")
    out.add_argument("--cache-dir", default="./cache", metavar="DIR",
                     help="page cache directory for resume (default ./cache)")
    out.add_argument("--raw-cache-dir", default="./raw_cache", metavar="DIR",
                     help="UNREDACTED cache directory (default ./raw_cache; gitignored)")
    out.add_argument("--include-raw-values", action="store_true",
                     help="include raw query/body values in outputs (off by default; "
                     "values are still redacted per the redaction rules)")
    out.add_argument("--no-raw-cache", action="store_true",
                     help="do not write the unredacted raw_cache at all")
    out.add_argument("--priority-keywords", default=None, metavar="LIST",
                     help="extra keywords that force the Priority flag (comma-separated)")

    return p


def _split_list(raw: Optional[str]) -> Optional[list[str]]:
    if raw is None:
        return None
    return [x.strip() for x in raw.split(",") if x.strip()]


def resolve_url(args_url: Optional[str]) -> str:
    if args_url:
        return args_url
    env = __import__("os").environ.get(ENV_URL_VAR)
    if env:
        return env
    return DEFAULT_MCP_URL


# ---------------------------------------------------------------------------
# Pipeline stages shared by live and --from-cache runs
# ---------------------------------------------------------------------------

def build_exchanges(raw_items: list[RawHistoryItem], auth_names: list[str], include_raw: bool) -> list[CapturedExchange]:
    exchanges: list[CapturedExchange] = []
    for item in raw_items:
        ex = parse_raw_item(item, auth_indicator_names=auth_names, include_raw_values=include_raw)
        if ex.has_request:
            exchanges.append(ex)
    return exchanges


def load_cache_items(cache_dir: Path) -> tuple[list[RawHistoryItem], int]:
    """Rebuild raw items from cached pages (oldest-offset first)."""
    items: list[RawHistoryItem] = []
    pages: list[tuple[int, int, str, str]] = []
    if not cache_dir.exists():
        return items, 0
    for f in sorted(cache_dir.glob("page_*.json")):
        try:
            data = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        text = data.get("result_text", "")
        tool = data.get("tool", "")
        # filename pattern page_{offset}_{count}
        parts = f.stem.split("_")
        offset, count = (int(parts[1]), int(parts[2])) if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit() else (0, 0)
        if is_end_sentinel(text):
            continue
        pages.append((offset, count, tool, text))
    pages.sort(key=lambda t: (t[0], t[1]))
    for offset, _count, tool, text in pages:
        page_key = f"page_{offset}_{_count}"
        dicts = parse_tool_output(text)
        items.extend(items_to_raw(dicts, tool_name=tool, page=page_key))
    return items, len(pages)


def finalize_outputs(
    exchanges: list[CapturedExchange],
    args: argparse.Namespace,
    meta: dict,
) -> int:
    """Dedup -> scope -> categorize -> priority -> write. Returns unique count."""
    # 1. dedup by (method, normalized path)
    acc = EndpointAccumulator()
    for i, ex in enumerate(exchanges):
        acc.add(ex, index=i)
    endpoints = acc.sorted_rows()

    # 2. scope
    scope_cfg = ScopeConfig.load(args.scope_file) if args.scope_file else ScopeConfig()
    endpoints, scope_counts = apply_scope(endpoints, scope_cfg, args.include_out_of_scope)

    # 3. categorize
    cat_file = args.categories_file or ("categories.yaml" if Path("categories.yaml").exists() else None)
    categorizer = Categorizer.load(cat_file)
    category_counts = categorize_all(categorizer, endpoints)

    # 4. priority
    apply_priority(endpoints, extra_keywords=_split_list(args.priority_keywords) or [])

    # 5. outputs
    paths = ReportPaths(
        output_dir=Path(args.output_dir),
        raw_cache=Path(args.raw_cache_dir),
    )
    write_outputs(
        endpoints,
        paths,
        total_requests=len(exchanges),
        category_counts=category_counts,
        scope_counts=scope_counts,
        meta=meta,
        keep_raw_values=args.include_raw_values,
    )

    # 6. unredacted cache (opt-out) - warn loudly
    if not args.no_raw_cache and exchanges:
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        raw_path = write_raw_cache(exchanges, Path(args.raw_cache_dir), run_id=run_id)
        print(
            f"[warn] raw_cache written: {raw_path} - contains UNREDACTED secrets; "
            "handle like a Burp project file (a .gitignore was generated inside it).",
            file=sys.stderr,
        )

    # 7. final stdout summary
    print()
    print("=" * 62)
    print("Summary")
    print("=" * 62)
    print(f"Total requests pulled : {len(exchanges)}")
    print(f"Unique endpoints      : {len(endpoints)}")
    for cat in sorted(category_counts, key=lambda c: -category_counts[c]):
        print(f"  {cat:<22}: {category_counts[cat]}")
    for status in ("in-scope", "unverified", "out-of-scope"):
        note = " (excluded)" if status == "out-of-scope" and not args.include_out_of_scope else ""
        print(f"  {status:<22}: {scope_counts.get(status, 0)}{note}")
    print(f"Outputs               : {Path(args.output_dir).resolve()}")
    return len(endpoints)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

async def cmd_list_tools(url: str, connect_timeout: float) -> int:
    client = McpHistoryClient(url=url, connect_timeout=connect_timeout)
    last_err: Optional[Exception] = None
    for candidate in client.candidate_urls(url):
        try:
            session, transport = await client._connect(candidate, connect_timeout)
        except Exception as e:  # noqa: BLE001 - want every failure mode here
            last_err = e
            print(f"[connect] {candidate} failed: {e}")
            continue
        try:
            tools = await client.list_tools(session)
            print(f"Connected via {candidate}")
            print(f"{len(tools)} tools available:")
            for t in tools:
                print(f"  - {t}")
            return 0
        finally:
            await client._disconnect(session, transport)
    print(f"error: could not connect to {url} (tried {client.candidate_urls(url)}): {last_err}",
          file=sys.stderr)
    return 2


def run(args: argparse.Namespace) -> int:
    url = resolve_url(args.mcp_url)
    meta: dict = {
        "mcp_url": url,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }

    if args.list_tools:
        return asyncio.run(cmd_list_tools(url, 10.0))

    if args.fresh:
        args.resume = False

    auth_names = _split_list(args.auth_indicators) or DEFAULT_AUTH_INDICATORS

    if args.from_cache:
        cache_dir = Path(args.cache_dir)
        items, n_pages = load_cache_items(cache_dir)
        if not items:
            print(f"error: no usable pages in {cache_dir} - run a live pull first",
                  file=sys.stderr)
            return 2
        meta.update(source="page cache", pages=n_pages)
        print(f"[cache] {n_pages} cached pages -> {len(items)} history items")
        exchanges = build_exchanges(items, auth_names, args.include_raw_values)
        return finalize_outputs(exchanges, args, meta)

    # live pull
    client = McpHistoryClient(
        url=url,
        page_size=max(1, args.page_size),
        max_retries=args.max_retries,
        cache_dir=args.cache_dir,
        read_timeout=args.read_timeout,
    )
    try:
        dicts = client.run_pull(tool_override=args.history_tool, resume=args.resume)
    except (ConnectionError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    meta.update(
        source="Burp MCP server",
        tool_name=client.stats.tool_name,
        endpoint=client.stats.endpoint_used,
        pages_fetched=client.stats.pages_fetched,
        pages_from_cache=client.stats.pages_cached_hits,
    )
    print(f"[pull] done: {client.stats.items} items via {client.stats.tool_name} "
          f"({client.stats.pages_fetched} fetched, {client.stats.pages_cached_hits} cached)")

    items = items_to_raw(dicts, tool_name=client.stats.tool_name, page="live")
    exchanges = build_exchanges(items, auth_names, args.include_raw_values)
    return finalize_outputs(exchanges, args, meta)


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\ninterrupted - page cache keeps progress; rerun to resume", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
