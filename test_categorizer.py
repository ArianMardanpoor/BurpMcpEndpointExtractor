"""Tests for burp_export.categorizer (pure functions, no network)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from burp_export.categorizer import Categorizer, categorize_all  # noqa: E402


@pytest.fixture(scope="module")
def cat() -> Categorizer:
    return Categorizer.defaults()


class TestDefaultRules:
    def test_auth_login(self, cat):
        assert cat.categorize("/login") == "Auth"

    def test_auth_oauth(self, cat):
        assert cat.categorize("/oauth/token") == "Auth"

    def test_account(self, cat):
        assert cat.categorize("/users/42/settings") == "User/Account"

    def test_search(self, cat):
        assert cat.categorize("/search") == "Search/Listing"

    def test_upload_by_prefix(self, cat):
        assert cat.categorize("/files/upload") == "File Upload/Download"

    def test_upload_by_content_type(self, cat):
        assert cat.categorize("/somewhere", request_ct="multipart/form-data") == "File Upload/Download"

    def test_admin(self, cat):
        assert cat.categorize("/admin/users") == "Admin/Privileged"

    def test_api_by_prefix(self, cat):
        assert cat.categorize("/api/v2/things") == "API/Internal"

    def test_graphql(self, cat):
        assert cat.categorize("/graphql") == "API/Internal"

    def test_websocket(self, cat):
        assert cat.categorize("/ws/live") == "WebSocket"

    def test_static(self, cat):
        assert cat.categorize("/static/js/app.min.js") == "Static/Third-party"

    def test_cdn_third_party_keyword(self, cat):
        # jquery keyword routes third-party library URLs to Static/Third-party
        assert cat.categorize("/ajax/libs/jquery.js") == "Static/Third-party"

    def test_uncategorized_fallback(self, cat):
        assert cat.categorize("/whatever/thing") == "Uncategorized"

    def test_longest_prefix_wins(self, cat):
        # /account/login is an explicit Auth prefix and longer than /account
        assert cat.categorize("/account/login") == "Auth"


class TestCustomRules:
    def test_user_added_category(self):
        c = Categorizer.from_config({
            "categories": {
                "Payments": {
                    "path_prefixes": ["/billing", "/payments"],
                    "keywords": ["invoice", "charge"],
                },
            }
        })
        assert c.categorize("/billing/invoices") == "Payments"
        assert c.categorize("/api/charge") == "Payments"  # keyword hit

    def test_regex_rule(self):
        c = Categorizer.from_config({
            "categories": {
                "Danger": {"regexes": [r"/exec\?cmd="]},
            }
        })
        assert c.categorize("/utils/exec?cmd=ls") == "Danger"
        assert c.categorize("/utils/other") == "Uncategorized"

    def test_invalid_regex_skipped(self):
        c = Categorizer.from_config({
            "categories": {
                "Broken": {"regexes": ["(["]},
                "OK": {"keywords": ["billing"]},
            }
        })
        assert c.categorize("/billing/x") == "OK"  # broken regex didn't crash matching

    def test_load_missing_file_uses_defaults(self, tmp_path):
        c = Categorizer.load(str(tmp_path / "nope.yaml"))
        assert c.categorize("/login") == "Auth"

    def test_load_yaml_file(self, tmp_path):
        f = tmp_path / "cats.yaml"
        f.write_text(
            "categories:\n  Custom:\n    keywords: [zzz]\n",
            encoding="utf-8",
        )
        c = Categorizer.load(str(f))
        assert c.categorize("/zzz/qqq") == "Custom"


class TestCategorizeAll:
    def test_counts(self, cat):
        class Ep:
            def __init__(self, pattern, request_content_types=None, response_content_types=None):
                self.pattern = pattern
                self.request_content_types = request_content_types or set()
                self.response_content_types = response_content_types or set()
                self.category = ""

        eps = [
            Ep("/login"),
            Ep("/login"),
            Ep("/api/thing"),
            Ep("/static/x.js"),
        ]
        counts = categorize_all(cat, eps)
        assert counts["Auth"] == 2
        assert counts["API/Internal"] == 1
        assert counts["Static/Third-party"] == 1
        assert eps[0].category == "Auth"
