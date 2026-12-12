"""Parsing of Burp MCP tool output.

Burp's official MCP Server (PortSwigger BApp "MCP Server") returns paginated
history tools as a blank-line-separated sequence of *individually* JSON-encoded
items — there is no outer JSON array::

    {"request": "...", "response": "...", "notes": "..."}
    {"request": "...", "response": "...", "notes": "..."}

On top of that, each item's raw HTTP text is truncated to 5,000 characters by
the extension, so a response blob may end mid-header or mid-body.

``parse_tool_output`` therefore:
1. tries strict JSON (covers other server shapes: a clean array, a single
   object, or an object with an ``items``/``entries``/``data`` list);
2. falls back to brace-matching extraction of top-level JSON objects;
3. drops non-dict junk (sentinels like ``Reached end of items``).

Each extracted dict is normalized into ``RawHistoryItem`` (see
``_item_to_raw``) which understands several field spellings for the raw
HTTP blobs.
"""

from __future__ import annotations

import json
import re
from typing import Any, Iterable

from .models import RawHistoryItem

# Tool result sentinels produced by the official extension.
END_SENTINELS = {
    "reached end of items",
    "no items found",
    "no results",
    "end of items",
    "access denied",
    "mcp history access denied",
    "mcp proxy history access denied",
}

# Field spellings tried, in order, for the raw request text.
_REQUEST_FIELDS = ("request", "request_raw", "raw_request", "http_request", "req")
_RESPONSE_FIELDS = ("response", "response_raw", "raw_response", "http_response", "resp")
_NOTES_FIELDS = ("notes", "annotations", "comment", "comments")
_URL_FIELDS = ("url", "full_url", "request_url")


def parse_tool_output(text: str) -> list[dict[str, Any]]:
    """Extract every history-item dict from a tool result string.

    Defensive by design: strict JSON first, then brace-matching. Returns a
    list of dicts (possibly empty); never raises on malformed input.
    """
    if not text:
        return []
    stripped = text.strip()

    # 1. strict JSON: array of items
    try:
        data = json.loads(stripped)
        return _coerce_item_list(data)
    except (json.JSONDecodeError, ValueError):
        pass

    # 2. strict JSON: single object (history item, or container with a list)
    try:
        data = json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        data = None
    if isinstance(data, dict):
        items = _coerce_item_list(data)
        if items:
            return items

    # 3. JSON array embedded in prose (some wrappers prepend text)
    m = re.search(r"\[.*\]", stripped, re.DOTALL)
    if m:
        try:
            data = json.loads(m.group(0))
            items = _coerce_item_list(data)
            if items:
                return items
        except (json.JSONDecodeError, ValueError):
            pass

    # 4. brace-matching extraction of top-level objects (handles the
    #    concatenated-objects-without-array case and truncated tails).
    return _extract_top_level_objects(stripped)


def _coerce_item_list(data: Any) -> list[dict[str, Any]]:
    """Normalize strict-JSON payloads into a list of item dicts."""
    if isinstance(data, list):
        return [d for d in data if isinstance(d, dict)]
    if isinstance(data, dict):
        # a lone history item looks like {"request": ..., "response": ...}
        if _looks_like_history_item(data):
            return [data]
        # containers: {"items": [...]}, {"entries": [...]}, {"data": [...]}
        for key in ("items", "entries", "data", "results", "history", "proxy_history"):
            inner = data.get(key)
            if isinstance(inner, list):
                return [d for d in inner if isinstance(d, dict)]
            if isinstance(inner, dict) and _looks_like_history_item(inner):
                return [inner]
    return []


def _looks_like_history_item(d: dict[str, Any]) -> bool:
    for f in _REQUEST_FIELDS:
        if f in d:
            return True
    return False


def _extract_top_level_objects(text: str) -> list[dict[str, Any]]:
    """Brace-match top-level ``{...}`` objects, skipping strings/escapes.

    Handles truncated JSON (unbalanced tail) by discarding the incomplete
    final object. Handles nested braces. Objects that parse to dicts are
    kept; failures (e.g. a ``{`` inside prose) are skipped silently.
    """
    items: list[dict[str, Any]] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] != "{":
            i += 1
            continue
        end = _find_object_end(text, i)
        if end is None:
            break  # truncated tail: no complete object from here on
        candidate = text[i : end + 1]
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict):
                items.append(obj)
        except (json.JSONDecodeError, ValueError):
            pass  # structurally complete but invalid interior - drop
        i = end + 1
    return items


def _find_object_end(text: str, start: int) -> int | None:
    """Index of the ``}`` closing the object opened at ``start``, or None."""
    depth = 0
    in_str = False
    esc = False
    for j in range(start, len(text)):
        cj = text[j]
        if in_str:
            if esc:
                esc = False
            elif cj == "\\":
                esc = True
            elif cj == '"':
                in_str = False
            continue
        if cj == '"':
            in_str = True
        elif cj == "{":
            depth += 1
        elif cj == "}":
            depth -= 1
            if depth == 0:
                return j
    return None


def is_end_sentinel(text: str) -> bool:
    """True when a tool result is the end-of-history sentinel, not data."""
    stripped = (text or "").strip().rstrip(".")
    return stripped.lower() in END_SENTINELS or stripped.lower() in {
        s.capitalize() for s in END_SENTINELS
    }


def items_to_raw(items: Iterable[dict[str, Any]], tool_name: str = "", page: str = "") -> list[RawHistoryItem]:
    """Convert extracted dicts into ``RawHistoryItem`` records."""
    out: list[RawHistoryItem] = []
    for d in items:
        out.append(_item_to_raw(d, tool_name, page))
    return out


def _item_to_raw(d: dict[str, Any], tool_name: str, page: str) -> RawHistoryItem:
    req = _first(d, _REQUEST_FIELDS, default="") or ""
    resp = _first(d, _RESPONSE_FIELDS, default="") or ""
    notes = _first(d, _NOTES_FIELDS, default="") or ""
    return RawHistoryItem(
        request_raw=req if isinstance(req, str) else json.dumps(req),
        response_raw=resp if isinstance(resp, str) else json.dumps(resp),
        notes=notes if isinstance(notes, str) else json.dumps(notes),
        tool_name=tool_name,
        page=page,
    )


def _first(d: dict[str, Any], fields: tuple[str, ...], default: Any = None) -> Any:
    for f in fields:
        if f in d and d[f] is not None:
            return d[f]
    return default


def item_has_url(d: dict[str, Any]) -> bool:
    """True if the raw dict carries a top-level URL field (unused by the
    official extension but present in some forks)."""
    return _first(d, _URL_FIELDS) is not None
