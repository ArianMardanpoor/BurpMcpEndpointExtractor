"""Typed data model shared by all pipeline stages.

Design notes
------------
* ``RawHistoryItem`` mirrors the wire format of Burp's MCP history tools:
  the official PortSwigger MCP Server encodes each proxy entry as a single
  JSON object ``{"request": <raw HTTP text>, "response": <raw HTTP text>,
  "notes": <annotations>}`` and paginated tools return many of those objects
  concatenated with a blank line separator (and *no* outer JSON array).
  The model therefore keeps the raw strings and parses them lazily, so the
  defensive multi-object / truncation handling lives in ``parser`` only.
* ``Endpoint`` is the normalized, deduplicated record that flows into
  categorization and reporting. ``raw`` keeps one representative captured
  request/response pair so ``endpoints.json`` stays self-contained.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class RequestInfo:
    """Parsed pieces of one captured HTTP request."""

    method: str = ""
    url: str = ""                      # full absolute URL (scheme://host/path?query)
    scheme: str = ""
    host: str = ""
    port: Optional[int] = None
    path: str = "/"                    # path only, no query string
    query_string: str = ""             # raw query string, no leading '?'
    content_type: str = ""
    headers: dict[str, str] = field(default_factory=dict)  # name (lower) -> value
    body: str = ""
    # Field names seen in the body (form fields / JSON keys); values stay out.
    body_keys: list[str] = field(default_factory=list)
    query_param_names: list[str] = field(default_factory=list)


@dataclass
class ResponseInfo:
    """Parsed pieces of one captured HTTP response (may be absent)."""

    status_code: Optional[int] = None
    content_type: str = ""
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class RawHistoryItem:
    """One history entry exactly as Burp's MCP tool reported it."""

    request_raw: str = ""
    response_raw: str = ""
    notes: str = ""
    tool_name: str = ""
    page: str = ""                     # cache key (e.g. "page_0_25") the item came from


@dataclass
class CapturedExchange:
    """A fully parsed request/response pair, before deduplication."""

    request: RequestInfo = field(default_factory=RequestInfo)
    response: ResponseInfo = field(default_factory=ResponseInfo)
    notes: str = ""
    # Session / auth indicator *names* only (never raw token values).
    auth_indicators: list[str] = field(default_factory=list)
    # Raw query values, kept only when --include-raw-values was passed.
    query_params_raw: dict[str, list[str]] = field(default_factory=dict)
    # Values that the redactor replaced, for the unredacted cache only.
    redacted_items: dict[str, str] = field(default_factory=dict)   # placeholder -> original
    source: RawHistoryItem = field(default_factory=RawHistoryItem)

    @property
    def has_request(self) -> bool:
        return bool(self.request.method or self.request.url or self.request.host)


@dataclass
class Endpoint:
    """A deduplicated endpoint pattern (one row of the final report)."""

    pattern: str = ""                  # normalized path pattern, e.g. /projects/{id}/branches
    method: str = ""
    example_url: str = ""              # one real captured URL for this pattern+method
    category: str = "Uncategorized"
    scope_status: str = "out-of-scope"          # in-scope | unverified | out-of-scope
    host: str = ""
    in_scope: bool = False
    unverified: bool = False
    # Auth indicator names seen across captured pairs (booleans exist per pair;
    # at pattern level we record that at least one pair had one).
    auth_required: bool = False
    auth_indicators: list[str] = field(default_factory=list)
    request_content_types: set[str] = field(default_factory=set)
    response_content_types: set[str] = field(default_factory=set)
    status_codes: set[int] = field(default_factory=set)
    notable_params: set[str] = field(default_factory=set)   # body keys + query param names
    priority: bool = False
    priority_reasons: list[str] = field(default_factory=list)
    occurrences: int = 0               # how many captured pairs collapsed into this row
    example_pair: Optional[CapturedExchange] = None          # representative pair (JSON export)
    first_seen_index: int = 0          # index in pull order (tie-break for example choice)
    tools: set[str] = field(default_factory=set)             # MCP tools it was seen via

    def to_dict(self, include_pair: bool = True) -> dict[str, Any]:
        """Serializable form used by ``endpoints.json``.

        The embedded ``example_pair`` is redacted/sanitized by the caller
        before it ever reaches this method (report pipeline order).
        """
        d: dict[str, Any] = {
            "pattern": self.pattern,
            "method": self.method,
            "example_url": self.example_url,
            "category": self.category,
            "scope_status": self.scope_status,
            "host": self.host,
            "auth_required": self.auth_required,
            "auth_indicators": sorted(self.auth_indicators),
            "request_content_types": sorted(self.request_content_types),
            "response_content_types": sorted(self.response_content_types),
            "status_codes": sorted(self.status_codes),
            "notable_params": sorted(self.notable_params),
            "priority": self.priority,
            "priority_reasons": sorted(self.priority_reasons),
            "occurrences": self.occurrences,
        }
        if include_pair and self.example_pair is not None:
            d["example_pair"] = {
                "request": {
                    "method": self.example_pair.request.method,
                    "url": self.example_pair.request.url,
                    "headers": dict(self.example_pair.request.headers),
                    "body_keys": list(self.example_pair.request.body_keys),
                    "query_param_names": list(self.example_pair.request.query_param_names),
                },
                "response": {
                    "status_code": self.example_pair.response.status_code,
                    "headers": dict(self.example_pair.response.headers),
                },
                "notes": self.example_pair.notes,
                "auth_indicators": list(self.example_pair.auth_indicators),
                "tool": self.example_pair.source.tool_name,
            }
        return d
