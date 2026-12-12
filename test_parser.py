"""Tests for burp_export.parser: defensive multi-object JSON handling."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from burp_export.parser import (  # noqa: E402
    is_end_sentinel,
    items_to_raw,
    parse_tool_output,
)


def _item(i: int = 1, req: str = "GET /x HTTP/1.1\r\nHost: h\r\n\r\n") -> dict:
    return {"request": req, "response": f"HTTP/1.1 200 OK\r\n\r\nbody{i}", "notes": ""}


class TestParseToolOutput:
    def test_concatenated_objects_no_array(self):
        # the official extension's format: newline-joined JSON objects
        text = json.dumps(_item(1)) + "\n\n" + json.dumps(_item(2))
        items = parse_tool_output(text)
        assert len(items) == 2
        assert items[0]["request"].startswith("GET")

    def test_clean_array(self):
        items = parse_tool_output(json.dumps([_item(1), _item(2)]))
        assert len(items) == 2

    def test_single_object(self):
        items = parse_tool_output(json.dumps(_item(7)))
        assert len(items) == 1
        assert "body7" in items[0]["response"]

    def test_container_object(self):
        items = parse_tool_output(json.dumps({"items": [_item(1), _item(2)]}))
        assert len(items) == 2

    def test_embedded_array_in_prose(self):
        text = "Here are the items:\n" + json.dumps([_item(1)]) + "\nthanks"
        items = parse_tool_output(text)
        assert len(items) == 1

    def test_truncated_tail_dropped(self):
        good = json.dumps(_item(1))
        text = good + "\n\n" + json.dumps(_item(2))[:20]  # cut mid-object
        items = parse_tool_output(text)
        assert len(items) == 1

    def test_nested_braces_in_strings(self):
        # JSON strings containing { and } must not confuse brace matching
        item = {"request": 'POST /x HTTP/1.1\r\n{"json": "with {braces} inside"}', "response": "", "notes": ""}
        text = json.dumps(item) + "\n\n" + json.dumps(_item(2))
        items = parse_tool_output(text)
        assert len(items) == 2
        assert "braces" in items[0]["request"]

    def test_empty_and_garbage(self):
        assert parse_tool_output("") == []
        assert parse_tool_output("not json at all { nope") == []
        assert parse_tool_output("Reached end of items") == []

    def test_non_dict_items_filtered(self):
        # strict array with mixed content: only dicts survive
        items = parse_tool_output(json.dumps([_item(1), "junk", 3]))
        assert len(items) == 1

    def test_field_aliases(self):
        # forks that spell the fields differently
        item = {"raw_request": "GET /y HTTP/1.1\r\nHost: h\r\n\r\n", "raw_response": "", "comment": "n"}
        items = parse_tool_output(json.dumps(item))
        assert len(items) == 1
        raw = items_to_raw(items)[0]
        assert raw.request_raw.startswith("GET /y")
        assert raw.notes == "n"


class TestEndSentinel:
    def test_official_sentinel(self):
        assert is_end_sentinel("Reached end of items")

    def test_variants(self):
        assert is_end_sentinel("Reached end of items.")
        assert is_end_sentinel("no items found")
        assert is_end_sentinel("Access denied")

    def test_non_sentinel(self):
        assert not is_end_sentinel('{"request": "x"}')
        assert not is_end_sentinel("")


class TestItemsToRaw:
    def test_page_and_tool_stamped(self):
        items = parse_tool_output(json.dumps([_item(1)]))
        raws = items_to_raw(items, tool_name="get_proxy_http_history", page="page_0_25")
        assert raws[0].tool_name == "get_proxy_http_history"
        assert raws[0].page == "page_0_25"
