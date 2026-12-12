"""Tests for burp_export.report: priority flags, markdown, raw cache."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from burp_export.models import Endpoint  # noqa: E402
from burp_export.report import (  # noqa: E402
    ReportPaths,
    apply_priority,
    compute_priority,
    generate_markdown,
    write_outputs,
    write_raw_cache,
)


def _endpoint(**kw) -> Endpoint:
    defaults = dict(
        pattern="/projects/{id}/branches",
        method="GET",
        example_url="http://example.com/projects/123/branches",
        host="example.com",
        category="API/Internal",
        notable_params={"q", "page"},
    )
    defaults.update(kw)
    ep = Endpoint(**defaults)
    ep.priority = False
    ep.priority_reasons = []
    return ep


class TestPriority:
    def test_id_like_segment_flags(self):
        ok, reasons = compute_priority(_endpoint())
        assert ok and "id-like path segment" in reasons

    def test_admin_keyword_flags(self):
        ok, reasons = compute_priority(_endpoint(pattern="/admin/users", example_url="http://example.com/admin/users"))
        assert ok and any(r.startswith("keyword:") for r in reasons)

    def test_multipart_flags(self):
        ep = _endpoint(pattern="/reports", example_url="http://example.com/reports")
        ep.request_content_types.add("multipart/form-data")
        ok, reasons = compute_priority(ep)
        assert ok and any("content-type" in r for r in reasons)

    def test_plain_endpoint_not_flagged(self):
        ok, _ = compute_priority(
            _endpoint(pattern="/search", example_url="http://example.com/search", notable_params=set())
        )
        assert not ok

    def test_extra_keywords(self):
        ep = _endpoint(pattern="/billing/charge", example_url="http://example.com/billing/charge")
        ok, reasons = compute_priority(ep, extra_keywords=["billing"])
        assert ok


class TestMarkdown:
    def test_summary_and_tables(self):
        eps = [
            _endpoint(category="API/Internal"),
            _endpoint(pattern="/admin/users", example_url="http://example.com/admin/users",
                      method="POST", category="Admin/Privileged"),
        ]
        md = generate_markdown(
            eps,
            category_counts={"API/Internal": 1, "Admin/Privileged": 1, "Uncategorized": 0},
            scope_counts={"in-scope": 2, "unverified": 0, "out-of-scope": 0},
            total_requests=17,
            meta={"tool_name": "get_proxy_http_history", "endpoint": "http://127.0.0.1:9876/"},
        )
        assert "Total requests pulled" in md and "**17**" in md
        assert "Unique endpoints" in md and "**2**" in md
        assert "| Endpoint Pattern | Method | Example | Auth Required | Notable Parameters | Priority |" in md
        assert "`/projects/{id}/branches`" in md
        assert "`/admin/users`" in md
        assert "## API/Internal" in md
        assert "MCP tool used" in md

    def test_auth_cell_and_params(self):
        ep = _endpoint()
        ep.auth_required = True
        md = generate_markdown([ep], {"API/Internal": 1}, {"in-scope": 1}, 1)
        assert "| Y |" in md
        # params cell lists both, comma-space separated
        assert "q, page" in md or "page, q" in md

    def test_empty_category_renders_placeholder(self):
        md = generate_markdown(
            [],
            {"API/Internal": 0, "Uncategorized": 0},
            {"in-scope": 0, "unverified": 0, "out-of-scope": 0},
            0,
        )
        assert "Unique endpoints: **0**" in md


class TestWriteOutputs:
    def test_all_three_files(self, tmp_path):
        eps = [_endpoint(), _endpoint(pattern="/login", example_url="http://example.com/login",
                                      method="POST", category="Auth", notable_params=set())]
        paths = ReportPaths(output_dir=tmp_path / "out")
        files = write_outputs(
            eps, paths, total_requests=5,
            category_counts={"API/Internal": 1, "Auth": 1},
            scope_counts={"in-scope": 2, "unverified": 0, "out-of-scope": 0},
            meta={"tool_name": "t"},
        )
        for key in ("markdown", "json", "raw_urls"):
            assert files[key].exists() and files[key].stat().st_size > 0

        data = json.loads(files["json"].read_text(encoding="utf-8"))
        assert data["meta"]["total_requests"] == 5
        assert len(data["endpoints"]) == 2
        assert data["meta"]["category_counts"]["Auth"] == 1

        urls = files["raw_urls"].read_text(encoding="utf-8").splitlines()
        assert sorted(urls) == [
            "http://example.com/login",
            "http://example.com/projects/123/branches",
        ]

    def test_json_sanitizes_headers(self, tmp_path, raw_api_json_item):
        from burp_export.normalizer import parse_raw_item
        from burp_export.normalizer import EndpointAccumulator

        ex = parse_raw_item(raw_api_json_item)
        acc = EndpointAccumulator()
        acc.add(ex)
        ep = acc.sorted_rows()[0]
        paths = ReportPaths(output_dir=tmp_path / "out")
        files = write_outputs([ep], paths, 1, {"API/Internal": 1}, {"in-scope": 1}, {})
        data = json.loads(files["json"].read_text(encoding="utf-8"))
        pair = data["endpoints"][0]["example_pair"]
        cookie_hdr = pair["request"]["headers"].get("cookie", "")
        assert cookie_hdr.startswith("[REDACTED]")  # value masked in export


class TestRawCache:
    def test_written_with_gitignore(self, tmp_path, raw_login_form_item):
        from burp_export.normalizer import parse_raw_item

        ex = parse_raw_item(raw_login_form_item)
        rc = tmp_path / "raw_cache"
        out = write_raw_cache([ex], rc, run_id="test")
        assert out.exists()
        gi = rc / ".gitignore"
        assert gi.exists() and "*" in gi.read_text(encoding="utf-8")
        payload = json.loads(out.read_text(encoding="utf-8"))
        assert payload["items"][0]["request_raw"].startswith("POST /login")
        assert "warning" in payload  # loud marker
