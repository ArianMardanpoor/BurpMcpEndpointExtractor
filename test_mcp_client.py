"""Tests for burp_export.mcp_client pure helpers (no network)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from burp_export.mcp_client import McpHistoryClient, PullStats  # noqa: E402


class TestCandidateUrls:
    def test_default_sse(self):
        urls = McpHistoryClient.candidate_urls("http://127.0.0.1:9876/sse")
        assert urls[0] == "http://127.0.0.1:9876/sse"
        assert "http://127.0.0.1:9876/" in urls
        assert "http://127.0.0.1:9876/mcp" in urls

    def test_root_maps_to_variants(self):
        urls = McpHistoryClient.candidate_urls("http://127.0.0.1:9876")
        assert urls[0] == "http://127.0.0.1:9876"  # as given first
        assert "http://127.0.0.1:9876/sse" in urls

    def test_bare_host_gets_scheme(self):
        urls = McpHistoryClient.candidate_urls("127.0.0.1:9876")
        assert urls[0] == "http://127.0.0.1:9876"

    def test_empty_default(self):
        urls = McpHistoryClient.candidate_urls("")
        assert urls[0] == "http://127.0.0.1:9876/sse"

    def no_dupes(self):
        urls = McpHistoryClient.candidate_urls("http://127.0.0.1:9876/sse")
        assert len(urls) == len(set(urls))


class TestPickHistoryTool:
    def test_exact_candidate_first(self):
        tool, _ = McpHistoryClient.pick_history_tool(
            ["something_else", "get_proxy_http_history", "get_http_history"]
        )
        assert tool == "get_proxy_http_history"

    def test_order_respected(self):
        # get_proxy_http_history is the primary candidate and ranks above
        # get_http_history, so when both exist the canonical name wins.
        tool, _ = McpHistoryClient.pick_history_tool(["get_http_history", "get_proxy_http_history"])
        assert tool == "get_proxy_http_history"

    def test_fuzzy_proxy_history(self):
        tool, _ = McpHistoryClient.pick_history_tool(["get_proxy_http_history_regex"])
        assert tool == "get_proxy_http_history_regex"

    def test_any_history(self):
        tool, _ = McpHistoryClient.pick_history_tool(["fetch_history_full"])
        assert tool == "fetch_history_full"

    def test_none(self):
        tool, _ = McpHistoryClient.pick_history_tool(["send_http_request", "scan"])
        assert tool is None


class TestPageCache:
    def test_save_load_roundtrip(self, tmp_path):
        c = McpHistoryClient(url="http://127.0.0.1:9876/sse", cache_dir=tmp_path)
        c.save_cached_page(0, 25, "get_proxy_http_history", {"count": 25, "offset": 0}, '["x"]')
        loaded = c.load_cached_page(0, 25)
        assert loaded == '["x"]'
        assert (tmp_path / "page_0_25.json").exists()

    def test_load_missing_none(self, tmp_path):
        c = McpHistoryClient(url="x", cache_dir=tmp_path)
        assert c.load_cached_page(99, 5) is None

    def test_load_corrupt_none(self, tmp_path):
        c = McpHistoryClient(url="x", cache_dir=tmp_path)
        (tmp_path / "page_9_9.json").write_text("{not json", encoding="utf-8")
        assert c.load_cached_page(9, 9) is None


class TestIsEndText:
    def test_sentinels(self):
        for text in ("Reached end of items", "Reached end of items.", "No items found", "Access denied"):
            assert McpHistoryClient._is_end_text(text)

    def test_data_is_not_sentinel(self):
        assert not McpHistoryClient._is_end_text('{"request": "x"}')
