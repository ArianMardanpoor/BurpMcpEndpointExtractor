"""HTTP exchange parsing + endpoint pattern normalization.

Pipeline pieces implemented here:
* ``parse_raw_item``      : RawHistoryItem -> CapturedExchange (lazy HTTP text
                             parsing; tolerant of Burp's 5,000-char truncation)
* ``normalize_path``       : /projects/abc123/branches/def456 -> /projects/{id}/branches/{id}
* ``build_pattern_key``    : method + normalized path + query-param signature
                             (so /search?q=a and /search?q=b collapse, but
                             ?q=a vs ?tag=b stay distinct)
* ``auth_indicator``       : session/auth presence detection from a parsed
                             request (configurable name list, boolean output)

The HTTP text parser is deliberately small: it handles request lines,
absolute-form and origin-form targets, header blocks, and best-effort bodies
(urlencoded / JSON). Binary or truncated bodies degrade to raw strings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import parse_qsl, urlsplit

from .models import CapturedExchange, Endpoint, RawHistoryItem, RequestInfo, ResponseInfo

# ---------------------------------------------------------------------------
# Config-ish constants (overridable via CLI/config in the full pipeline)
# ---------------------------------------------------------------------------

#: Header/cookie/param names that signal an authenticated session.
#: Configurable at runtime through ``--auth-indicators`` / config file; this
#: is the default set.
DEFAULT_AUTH_INDICATORS: list[str] = [
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-session-token",
    "session",
    "sess",
    "sid",
    "jsessionid",
    "phpsessid",
    "csrftoken",
    "x-csrf-token",
    "api-key",
    "access_token",
    "id_token",
    "token",
    "bearer",
]

#: Path segment shapes that become ``{id}``.
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_LONG_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_NUMERIC_RE = re.compile(r"^\d+$")
_HASHLIKE_RE = re.compile(r"^[A-Za-z0-9_-]{20,}$")  # opaque ids (git sha, slugs)
_ULID_RE = re.compile(r"^[0-9A-HJKMNP-TV-Z]{26}$")

# File extensions that should NOT be collapsed (they are the resource name).
_KEEP_SUFFIXES = {
    ".js", ".mjs", ".css", ".map", ".json", ".xml", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".webm", ".pdf", ".txt", ".html", ".htm", ".wasm",
}


# ---------------------------------------------------------------------------
# Raw HTTP text parsing
# ---------------------------------------------------------------------------

@dataclass
class _SplitHttpMessage:
    start_line: str = ""
    headers: list[tuple[str, str]] = field(default_factory=list)
    body: str = ""
    truncated: bool = False


def _split_message(text: str) -> _SplitHttpMessage:
    """Split a raw HTTP message into start line / headers / body.

    Tolerant mode: header block ends at the first blank line; if the message
    was truncated before any blank line, everything after the first line is
    treated as headers and ``truncated`` is set.
    """
    if not text:
        return _SplitHttpMessage()
    # normalize line endings for parsing only
    normalized = text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    if not lines:
        return _SplitHttpMessage()
    start_line = lines[0].strip()
    idx = 1
    headers: list[tuple[str, str]] = []
    body_start: Optional[int] = None
    truncated = True
    for i in range(1, len(lines)):
        line = lines[i]
        if not line.strip():
            body_start = i + 1
            truncated = False
            break
        m = re.match(r"^([A-Za-z0-9-]+)[ \t]*:[ \t]*(.*)$", line)
        if m:
            headers.append((m.group(1).lower(), m.group(2).strip()))
        # non-header, non-blank line inside the header block: skip (noise)
    body = ""
    if body_start is not None:
        body = "\n".join(lines[body_start:])
    elif headers:
        # truncated before blank line: no body available
        body = ""
    return _SplitHttpMessage(
        start_line=start_line,
        headers=headers,
        body=body,
        truncated=truncated or _looks_truncated(text),
    )


def _looks_truncated(text: str) -> bool:
    """Heuristic: Burp's MCP extension caps each blob at 5,000 chars."""
    return len(text) >= 4990


def _header_dict(headers: list[tuple[str, str]]) -> dict[str, str]:
    d: dict[str, str] = {}
    for k, v in headers:
        if k not in d:
            d[k] = v
    return d


def _parse_request_line(line: str) -> tuple[str, str, str]:
    """Returns (method, target, version) from a request line; blanks on fail."""
    m = re.match(r"^([A-Za-z]+)[ \t]+(\S+)(?:[ \t]+(HTTP/[12](?:\.\d)?))?$", line)
    if not m:
        return "", "", ""
    return m.group(1).upper(), m.group(2), m.group(3) or ""


_REQUEST_LINE_RE = re.compile(r"^([A-Za-z]+)[ \t]+(\S+)(?:[ \t]+(HTTP/[12](?:\.\d)?))?$")


def _parse_status_line(line: str) -> Optional[int]:
    m = re.match(r"^HTTP/[12](?:\.\d)?[ \t]+(\d{3})", line)
    return int(m.group(1)) if m else None


def _parse_url(target: str, headers: dict[str, str]) -> tuple[str, str, str, Optional[int], str, str]:
    """Resolve (url, scheme, host, port, path, query) from a request target.

    Supports absolute-form (http://host/path) and origin-form (/path),
    falling back to Host header for origin-form.
    """
    target = target.strip()
    if "://" in target:
        parts = urlsplit(target)
        scheme = parts.scheme or "http"
        host = parts.netloc.rpartition("@")[2] or parts.hostname or ""
        port = parts.port
        path = parts.path or "/"
        query = parts.query
        url = target
        # strip credentials embedded in the URL (user:pass@host)
        if "@" in parts.netloc:
            url = f"{scheme}://{host}{(':' + str(port)) if port else ''}{path}"
            url += f"?{query}" if query else ""
        return url, scheme, host, port, path, query

    # origin-form
    qpos = target.find("?")
    if qpos >= 0:
        path = target[:qpos] or "/"
        query = target[qpos + 1:]
    else:
        path = target or "/"
        query = ""
    host_header = headers.get("host", "")
    if host_header:
        host = host_header.split("@")[-1]
        if host.startswith("["):  # IPv6 literal
            host = host.strip("[]")
        hp = host.split(":")
        if len(hp) == 2 and hp[1].isdigit():
            host, port_str = hp[0], int(hp[1])
        else:
            port_str = None
    else:
        host, port_str = "", None
    scheme = "https" if headers.get("x-scheme", "").lower() == "https" else "http"
    port = port_str
    path = path or "/"
    url = f"{scheme}://{host}{(':' + str(port)) if port else ''}{path}"
    url += f"?{query}" if query else ""
    return url, scheme, host, port, path, query


def _parse_body(content_type: str, body: str) -> list[str]:
    """Extract field *names* from a request body. Values are never returned."""
    if not body:
        return []
    ct = (content_type or "").lower()
    names: list[str] = []
    if "application/json" in ct or (not ct and body.lstrip()[:1] in ("{", "[")):
        try:
            data = json.loads(body)
        except (json.JSONDecodeError, ValueError):
            data = None
        if data is not None:
            names.extend(_json_keys(data))
            return names
    # urlencoded (default when CT missing or form-ish)
    if "form" in ct or not ct or "urlencoded" in ct:
        try:
            pairs = parse_qsl(body, keep_blank_values=True)
        except ValueError:
            pairs = []
        seen: list[str] = []
        for k, _v in pairs:
            if k and k not in seen:
                seen.append(k)
        names.extend(seen)
    elif "json" in ct:
        pass  # handled above; JSON parse failed -> no keys
    elif "multipart" in ct:
        # best-effort: name= from Content-Disposition headers
        for m in re.finditer(r'(?i)content-disposition:.*?name="([^"]+)"', body):
            if m.group(1) not in names:
                names.append(m.group(1))
    return names


def _json_keys(data: Any, prefix: str = "", depth: int = 0) -> list[str]:
    """Top-level (and one nested level of) JSON object keys, dotted paths."""
    keys: list[str] = []
    if isinstance(data, dict):
        for k, v in data.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            keys.append(full)
            if depth < 1 and isinstance(v, dict):
                keys.extend(_json_keys(v, full, depth + 1))
    elif isinstance(data, list):
        for item in data[:3]:  # sample a few elements only
            keys.extend(_json_keys(item, prefix, depth + 1))
    return keys


# ---------------------------------------------------------------------------
# RawHistoryItem -> CapturedExchange
# ---------------------------------------------------------------------------

def parse_raw_item(
    item: RawHistoryItem,
    auth_indicator_names: Optional[list[str]] = None,
    include_raw_values: bool = False,
) -> CapturedExchange:
    """Parse one raw history item into a structured exchange.

    ``auth_indicator_names``: names (headers/cookies/params) that count as a
    session/auth indicator; presence is stored as boolean + names (no values).
    ``include_raw_values``: when True, query parameter raw values are kept on
    the exchange (used by --include-raw-values and the raw cache writer).
    """
    ex = CapturedExchange()
    ex.notes = item.notes
    ex.source = item

    if not item.request_raw:
        return ex  # nothing captured (e.g. websocket-only entry): stays empty

    req_split = _split_message(item.request_raw)
    req_headers = _header_dict(req_split.headers)
    method, target, _version = _parse_request_line(req_split.start_line)
    url, scheme, host, port, path, query = _parse_url(target, req_headers)
    ex.request = RequestInfo(
        method=method,
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query_string=query,
        content_type=req_headers.get("content-type", ""),
        headers=req_headers,
        body=req_split.body,
        body_keys=_parse_body(req_headers.get("content-type", ""), req_split.body),
        query_param_names=_query_param_names(query),
    )

    # session/auth indicators: names only, stored as boolean signal
    ex.auth_indicators = auth_indicator(
        ex.request, extra_names=auth_indicator_names
    )

    # raw query values only when explicitly requested
    if include_raw_values and query:
        ex.query_params_raw = _query_params_raw(query)

    # response (may be empty for timeouts / truncated captures)
    if item.response_raw:
        resp_split = _split_message(item.response_raw)
        status = _parse_status_line(resp_split.start_line)
        resp_headers = _header_dict(resp_split.headers)
        ex.response = ResponseInfo(
            status_code=status,
            content_type=resp_headers.get("content-type", ""),
            headers=resp_headers,
        )
    return ex


def _query_param_names(query: str) -> list[str]:
    if not query:
        return []
    seen: list[str] = []
    for k, _v in parse_qsl(query, keep_blank_values=True):
        if k and k not in seen:
            seen.append(k)
    return seen


def _query_params_raw(query: str) -> dict[str, list[str]]:
    if not query:
        return {}
    out: dict[str, list[str]] = {}
    for k, v in parse_qsl(query, keep_blank_values=True):
        out.setdefault(k, []).append(v)
    return out


# ---------------------------------------------------------------------------
# Auth indicator detection
# ---------------------------------------------------------------------------

def auth_indicator(request: RequestInfo, extra_names: Optional[list[str]] = None) -> list[str]:
    """Names of session/auth indicators present in this request (no values).

    Checks headers, cookie names, and query params against the configured
    indicator list. Returns a sorted list of matched indicator names; the
    caller treats non-empty as "auth/session present" (boolean).
    """
    names = {n.lower() for n in (extra_names or [])} | {
        n.lower() for n in DEFAULT_AUTH_INDICATORS
    }
    found: set[str] = set()
    # headers (exact and suffix matches, e.g. x-auth-token contains auth-token)
    for h in request.headers:
        hl = h.lower()
        for n in names:
            if hl == n or hl.endswith("-" + n) or hl == "x-" + n:
                found.add(h)
                break
        # bearer/basic schemes are always an auth indicator
        if hl == "authorization":
            found.add("authorization")
    # cookie names
    cookie_header = request.headers.get("cookie", "")
    if cookie_header:
        for part in cookie_header.split(";"):
            cname = part.split("=", 1)[0].strip().lower()
            if not cname:
                continue
            for n in names:
                if cname == n or n in cname:
                    found.add(cname)
                    break
    # query params (e.g. ?token=... in a link)
    for p in request.query_param_names:
        pl = p.lower()
        for n in names:
            if pl == n or n in pl:
                found.add(p)
                break
    return sorted(found)


# ---------------------------------------------------------------------------
# Path normalization
# ---------------------------------------------------------------------------

def _segment_is_id(segment: str) -> bool:
    """Should this path segment become ``{id}``?"""
    if not segment or segment in (".", ".."):
        return False
    # never collapse fixed file-ish segments
    dot = segment.rfind(".")
    if dot > 0:
        ext = segment[dot:].lower()
        if ext in _KEEP_SUFFIXES:
            return False
    if _UUID_RE.match(segment):
        return True
    if _NUMERIC_RE.match(segment) and len(segment) <= 19:  # int64-ish
        return True
    if _LONG_HEX_RE.match(segment):
        return True
    if _ULID_RE.match(segment):
        return True
    # mixed long opaque tokens: abc123def456... (>= 20 chars, both cases+digits)
    if len(segment) >= 20 and _HASHLIKE_RE.match(segment) and any(c.isdigit() for c in segment):
        return True
    # long pure-alpha slugs stay (they carry meaning)
    return False


def normalize_path(path: str) -> str:
    """/projects/abc123/... -> /projects/{id}/...

    Rules:
    * UUIDs, long hex, ULIDs, numeric ids, long opaque mixed tokens -> {id}
    * file extensions in ``_KEEP_SUFFIXES`` are kept verbatim
    * consecutive id segments each become {id} (no {id2}); callers dedup by
      pattern so /projects/{id}/branches/{id} is one row
    * trailing slashes normalized away; empty path -> "/"
    """
    if not path:
        return "/"
    segments = [s for s in path.split("/") if s not in ("",)]
    out: list[str] = []
    for seg in segments:
        out.append("{id}" if _segment_is_id(seg) else seg)
    normalized = "/" + "/".join(out)
    return normalized.rstrip("/") or "/"


def denormalize_example(pattern: str, original_path: str) -> str:
    """Fill a pattern's {id} placeholders with segments from a real path.

    Used to build human-friendly examples when only the pattern survived.
    """
    p_segs = [s for s in pattern.split("/") if s]
    o_segs = [s for s in original_path.split("/") if s]
    out: list[str] = []
    oi = 0
    for seg in p_segs:
        if seg == "{id}" and oi < len(o_segs):
            out.append(o_segs[oi])
        else:
            out.append(seg)
        oi += 1
    return "/" + "/".join(out)


def build_pattern_key(exchange: CapturedExchange) -> str:
    """Dedup key: method + normalized path + sorted query-param names."""
    return f"{exchange.request.method} {normalize_path(exchange.request.path)}"


def pattern_query_signature(exchange: CapturedExchange) -> str:
    """Query-param-name signature; empty params -> '' (canonical)."""
    names = sorted(exchange.request.query_param_names)
    return "&".join(names) if names else ""


# ---------------------------------------------------------------------------
# Endpoint assembly (dedup)
# ---------------------------------------------------------------------------

@dataclass
class EndpointAccumulator:
    """Groups CapturedExchanges into deduplicated rows.

    Key: (method, normalized path). Query-param-name signatures are kept on
    the row's notable_params; one real example URL is retained per row.
    """

    rows: dict[tuple[str, str], Any] = field(default_factory=dict)

    def add(self, exchange: CapturedExchange, index: int = 0) -> None:
        key = (exchange.request.method, normalize_path(exchange.request.path))
        if key not in self.rows:
            self._create_row(key, exchange, index)
        else:
            self._merge_into_row(key, exchange)

    def _create_row(self, key: tuple[str, str], exchange: CapturedExchange, index: int) -> None:
        pattern = key[1]
        example_url = exchange.request.url or _url_from_parts(exchange)
        self.rows[key] = Endpoint(
            pattern=pattern,
            method=key[0],
            example_url=example_url,
            host=exchange.request.host,
            occurrences=1,
            first_seen_index=index,
            example_pair=exchange,
            notable_params=set(exchange.request.body_keys)
            | set(exchange.request.query_param_names),
            status_codes={exchange.response.status_code}
            if exchange.response.status_code is not None
            else set(),
            request_content_types={exchange.request.content_type} - {""},
            response_content_types={exchange.response.content_type} - {""},
            auth_required=bool(exchange.auth_indicators),
            auth_indicators=list(exchange.auth_indicators),
            tools={exchange.source.tool_name} - {""},
        )

    def _merge_into_row(self, key: tuple[str, str], exchange: CapturedExchange) -> None:
        row = self.rows[key]
        row.occurrences += 1
        row.notable_params |= set(exchange.request.body_keys) | set(
            exchange.request.query_param_names
        )
        if exchange.response.status_code is not None:
            row.status_codes.add(exchange.response.status_code)
        if exchange.request.content_type:
            row.request_content_types.add(exchange.request.content_type)
        if exchange.response.content_type:
            row.response_content_types.add(exchange.response.content_type)
        if exchange.auth_indicators:
            row.auth_required = True
            row.auth_indicators = sorted(set(row.auth_indicators) | set(exchange.auth_indicators))
        if exchange.source.tool_name:
            row.tools.add(exchange.source.tool_name)

    def sorted_rows(self) -> list[Any]:
        return sorted(self.rows.values(), key=lambda r: (r.pattern, r.method))


def _url_from_parts(exchange: CapturedExchange) -> str:
    r = exchange.request
    netloc = r.host + (f":{r.port}" if r.port else "")
    return f"{r.scheme}://{netloc}{r.path}" + (f"?{r.query_string}" if r.query_string else "")
