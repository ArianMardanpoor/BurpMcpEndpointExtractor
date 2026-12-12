"""Tests for burp_export.normalizer (pure functions, no network)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from burp_export.models import CapturedExchange, RawHistoryItem  # noqa: E402
from burp_export.normalizer import (  # noqa: E402
    DEFAULT_AUTH_INDICATORS,
    EndpointAccumulator,
    auth_indicator,
    build_pattern_key,
    normalize_path,
    parse_raw_item,
)


# ---------------------------------------------------------------------------
# normalize_path
# ---------------------------------------------------------------------------

class TestNormalizePath:
    def test_uuid_segments_collapse(self):
        assert normalize_path(
            "/projects/123e4567-e89b-12d3-a456-426614174000/branches/987"
        ) == "/projects/{id}/branches/{id}"

    def test_numeric_id_collapses(self):
        assert normalize_path("/users/42/settings") == "/users/{id}/settings"

    def test_long_hex_collapses(self):
        assert normalize_path("/files/deadbeefcafedeadbeefcafe") == "/files/{id}"

    def test_long_opaque_token_collapses(self):
        assert normalize_path(
            "/branches/feature-slug-1a2b3c4d5e6f7a8b9c0d1e2f"
        ) == "/branches/{id}"

    def test_static_suffixes_kept(self):
        assert normalize_path("/static/js/app.min.js") == "/static/js/app.min.js"

    def test_plain_words_kept(self):
        assert normalize_path("/projects/branches") == "/projects/branches"

    def test_alpha_slug_kept(self):
        # 12-char alpha slug is meaningful, stays
        assert normalize_path("/wiki/gettingstarted") == "/wiki/gettingstarted"

    def test_trailing_slash_normalized(self):
        assert normalize_path("/login/") == "/login"

    def test_root(self):
        assert normalize_path("") == "/"
        assert normalize_path("/") == "/"


# ---------------------------------------------------------------------------
# parse_raw_item
# ---------------------------------------------------------------------------

class TestParseRawItem:
    def test_api_json_item(self, raw_api_json_item):
        ex = parse_raw_item(raw_api_json_item)
        assert ex.request.method == "GET"
        assert ex.request.host == "example.com"
        assert ex.request.path == "/api/v2/projects/123e4567-e89b-12d3-a456-426614174000/branches"
        assert ex.request.scheme == "http"
        # query string kept raw as captured (percent-encoded); names decoded
        assert ex.request.query_string == "q=status%3Aopen"
        assert ex.request.query_param_names == ["q"]
        assert ex.request.headers["accept"] == "application/json"  # kept verbatim
        # fixture sends Accept only; no request Content-Type header present
        assert ex.request.content_type == ""

    def test_login_form_body_keys(self, raw_login_form_item):
        ex = parse_raw_item(raw_login_form_item)
        assert ex.request.method == "POST"
        assert ex.request.body_keys == ["username", "password", "remember"]
        assert ex.response.status_code == 302
        assert "location" in ex.response.headers

    def test_absolute_url_request(self):
        item = RawHistoryItem(request_raw=(
            "GET https://example.com/api/x?a=1 HTTP/1.1\r\n"
            "Accept: */*\r\n\r\n"
        ))
        ex = parse_raw_item(item)
        assert ex.request.url == "https://example.com/api/x?a=1"
        assert ex.request.host == "example.com"
        assert ex.request.query_param_names == ["a"]

    def test_empty_item(self):
        ex = parse_raw_item(RawHistoryItem())
        assert not ex.has_request

    def test_truncated_request(self):
        # no blank line before body - header block only, must not crash
        item = RawHistoryItem(request_raw="GET /x HTTP/1.1\r\nHost: h\r\nContent-T")
        ex = parse_raw_item(item)
        assert ex.request.method == "GET"
        assert ex.request.host == "h"


# ---------------------------------------------------------------------------
# auth_indicator
# ---------------------------------------------------------------------------

class TestAuthIndicator:
    def test_session_cookie_detected(self, raw_api_json_item):
        ex = parse_raw_item(raw_api_json_item)
        assert ex.auth_indicators, "cookie-based session must be detected"
        assert "cookie" in [i.lower() for i in ex.auth_indicators] or any(
            "session" in i.lower() or "csrftoken" in i.lower() for i in ex.auth_indicators
        )

    def test_authorization_bearer_detected(self, raw_upload_item):
        ex = parse_raw_item(raw_upload_item)
        assert "authorization" in [i.lower() for i in ex.auth_indicators]

    def test_no_auth_on_static(self, raw_static_item):
        ex = parse_raw_item(raw_static_item)
        assert ex.auth_indicators == []

    def test_custom_indicator_names(self, raw_static_item):
        ex = parse_raw_item(raw_static_item, auth_indicator_names=["x-custom-auth"])
        # none present in this fixture, still empty
        assert ex.auth_indicators == []
        # but the default set includes ours
        assert "x-custom-auth" not in DEFAULT_AUTH_INDICATORS


# ---------------------------------------------------------------------------
# dedup via EndpointAccumulator
# ---------------------------------------------------------------------------

class TestDedup:
    def _ex(self, path: str, method: str = "GET", host: str = "example.com") -> CapturedExchange:
        return parse_raw_item(RawHistoryItem(request_raw=(
            f"{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"
        )))

    def test_same_pattern_dedups(self):
        acc = EndpointAccumulator()
        acc.add(self._ex("/projects/111/branches"))
        acc.add(self._ex("/projects/222/branches"))
        rows = acc.sorted_rows()
        assert len(rows) == 1
        assert rows[0].occurrences == 2
        assert rows[0].pattern == "/projects/{id}/branches"
        assert rows[0].example_url  # one real example kept

    def test_different_methods_stay_separate(self):
        acc = EndpointAccumulator()
        acc.add(self._ex("/projects", method="GET"))
        acc.add(self._ex("/projects", method="POST"))
        assert len(acc.sorted_rows()) == 2

    def test_static_not_merged_with_ids(self):
        # .js files keep their name; two different .js files must NOT collapse
        acc = EndpointAccumulator()
        acc.add(self._ex("/static/app.min.js"))
        acc.add(self._ex("/static/other.min.js"))
        rows = acc.sorted_rows()
        assert len(rows) == 2
        assert rows[0].pattern == "/static/app.min.js"
        assert rows[1].pattern == "/static/other.min.js"


# ---------------------------------------------------------------------------
# build_pattern_key
# ---------------------------------------------------------------------------

def test_build_pattern_key():
    ex = parse_raw_item(RawHistoryItem(request_raw=(
        "GET /api/v2/projects/123e4567-e89b-12d3-a456-426614174000 HTTP/1.1\r\nHost: h\r\n\r\n"
    )))
    assert build_pattern_key(ex) == "GET /api/v2/projects/{id}"
