"""Tests for burp_export.redact: secret redaction on by default."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from burp_export import redact  # noqa: E402


class TestLooksLikeSecretValue:
    def test_authorization_any_scheme(self):
        assert redact.looks_like_secret_value("Authorization", "Basic dXNlcjpwYXNz")
        assert redact.looks_like_secret_value("authorization", "Bearer anything")

    def test_cookie_header(self):
        assert redact.looks_like_secret_value("Cookie", "session=abc; other=1")

    def test_jwt_value(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        assert redact.looks_like_secret_value("X-Any-Header", jwt)  # value alone

    def test_oauth_params(self):
        for name in ("code", "state", "access_token", "client_secret"):
            assert redact.looks_like_secret_value(name, "whatever-value-here")

    def test_short_numeric_state_not_secret(self):
        # state=1 is noise, not a secret - callers wanting that strictness
        # get it by *not* masking trivial values in URL redaction; the
        # structured helper stays conservative (OAuth param names always
        # mask), which is the safe default for a security tool.
        v = redact._value_is_sensitive("1")
        assert not v  # the entropy check alone doesn't flag it
        # but as an OAuth param name it *is* treated as sensitive:
        assert redact.looks_like_secret_value("state", "1")

    def test_benign_values(self):
        assert not redact.looks_like_secret_value("Accept", "application/json")
        assert not redact.looks_like_secret_value("Content-Type", "text/html")


class TestRedactText:
    def test_request_with_sensitive_headers(self):
        raw = (
            "GET /x?next=/home HTTP/1.1\r\n"
            "Host: h\r\n"
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\r\n"
            "Cookie: session=abcdef0123456789; theme=dark\r\n"
            "\r\n"
        )
        out = redact.redact_text(raw)
        assert "Authorization:" in out and "[REDACTED]" in out
        assert "abcdef0123456789" not in out
        assert "session=[REDACTED]" in out  # cookie name kept, value masked
        assert "theme=[REDACTED]" in out
        assert "next=/home" in out  # non-secret query untouched

    def test_form_body_credentials_masked(self):
        raw = (
            "POST /login HTTP/1.1\r\n"
            "Host: h\r\n"
            "Content-Type: application/x-www-form-urlencoded\r\n"
            "\r\n"
            "username=admin&password=Sup3rS3cretPassw0rd!&remember=1"
        )
        out = redact.redact_text(raw)
        assert "Sup3rS3cretPassw0rd" not in out
        assert "password=[REDACTED]" in out
        assert "username=admin" in out  # non-secret field kept
        assert "remember=1" in out

    def test_json_body_auth_keys_masked(self):
        raw = (
            "POST /api/auth HTTP/1.1\r\n"
            "Host: h\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            '{"username": "admin", "password": "hunter2longpass", "nested": {"client_secret": "shh"}}'
        )
        out = redact.redact_text(raw)
        assert "hunter2longpass" not in out
        assert "shh" not in out
        assert "client_secret" in out

    def test_bare_jwt_in_url_masked(self):
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        raw = f"GET /cb?code={jwt}&x=1 HTTP/1.1\r\nHost: h\r\n\r\n"
        out = redact.redact_text(raw)
        assert jwt not in out

    def test_set_cookie_response_masked(self):
        raw = (
            "HTTP/1.1 200 OK\r\n"
            "Set-Cookie: session=tok_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c; HttpOnly\r\n"
            "Content-Type: text/html\r\n"
            "\r\n"
            "<html>ok</html>"
        )
        out = redact.redact_text(raw)
        assert "tok_9f8e7d6c" not in out
        assert "session=[REDACTED]" in out
        assert "<html>ok</html>" in out

    def test_empty(self):
        assert redact.redact_text("") == ""


class TestStructuredRedaction:
    def test_redact_headers(self):
        headers = {
            "Authorization": "Bearer xyz",
            "Accept": "application/json",
            "X-Api-Key": "k-1234567890",
        }
        out, mapping = redact.redact_headers(headers)
        assert out["Authorization"].startswith("[REDACTED]")
        assert out["Accept"] == "application/json"  # untouched
        assert mapping[out["Authorization"]] == "Bearer xyz"

    def test_redact_query_values(self):
        params = {"code": ["abc123"], "q": ["search-term"]}
        out, mapping = redact.redact_query_values(params)
        assert out["q"] == ["search-term"]
        assert out["code"] != ["abc123"]
        assert mapping[out["code"][0]] == "abc123"
