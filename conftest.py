"""Shared pytest fixtures: sample raw history items + parsed exchanges."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from burp_export.models import RawHistoryItem  # noqa: E402


def make_raw(request_text: str, response_text: str = "", notes: str = "", tool: str = "get_proxy_http_history", page: str = "page_0_25") -> RawHistoryItem:
    return RawHistoryItem(
        request_raw=request_text,
        response_raw=response_text,
        notes=notes,
        tool_name=tool,
        page=page,
    )


@pytest.fixture
def raw_api_json_item() -> RawHistoryItem:
    """GET /api/v2/projects/123e4567-e89b-12d3-a456-426614174000/branches?q=x
    with a session cookie and JSON response."""
    return make_raw(
        "GET /api/v2/projects/123e4567-e89b-12d3-a456-426614174000/branches?q=status%3Aopen HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Accept: application/json\r\n"
        "Cookie: session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc123def456ghi789; csrftoken=deadbeefcafe\r\n"
        "\r\n",
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Set-Cookie: session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc123def456ghi789; Path=/; HttpOnly\r\n"
        "\r\n"
        '{"data": [{"id": 1, "name": "main"}], "page": 1}',
    )


@pytest.fixture
def raw_login_form_item() -> RawHistoryItem:
    """POST /login with urlencoded credentials (the classic sensitive case)."""
    return make_raw(
        "POST /login HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: 47\r\n"
        "\r\n"
        "username=admin&password=Sup3rS3cretPassw0rd!&remember=1",
        "HTTP/1.1 302 Found\r\n"
        "Location: /dashboard\r\n"
        "Set-Cookie: session=tok_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c; HttpOnly\r\n"
        "\r\n",
    )


@pytest.fixture
def raw_upload_item() -> RawHistoryItem:
    return make_raw(
        "POST /admin/reports/42/import HTTP/1.1\r\n"
        "Host: console.example.com\r\n"
        "Content-Type: multipart/form-data; boundary=XYZ\r\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\r\n"
        "\r\n"
        "--XYZ\r\n"
        'Content-Disposition: form-data; name="file"; filename="report.csv"\r\n'
        "Content-Type: text/csv\r\n"
        "\r\n"
        "a,b,c\r\n"
        "--XYZ--\r\n",
        "HTTP/1.1 202 Accepted\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"queued": true}',
    )


@pytest.fixture
def raw_static_item() -> RawHistoryItem:
    return make_raw(
        "GET /static/js/app.min.js HTTP/1.1\r\n"
        "Host: cdn.example.net\r\n"
        "\r\n",
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/javascript\r\n"
        "\r\n"
        "console.log('hi')",
    )
