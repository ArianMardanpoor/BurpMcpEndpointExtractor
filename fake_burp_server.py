"""Fake Burp MCP server for development and end-to-end tests.

Mimics the official PortSwigger MCP Server extension closely enough to
exercise the real client code path:

* tool name ``get_proxy_http_history`` with required ``count``/``offset``
* pagination semantics identical to the extension (drop offset, take count)
* items joined with a blank line, each item a standalone JSON object
  (no outer array) - exactly the "multiple JSON objects concatenated"
  case the defensive parser exists for
* ``Reached end of items`` sentinel past the end
* each item is ``{"request": <raw HTTP text>, "response": <raw>, "notes": str}``

It never talks to anything besides its localhost listener.

Usage: python dev/fake_burp_server.py [--port 9876]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from mcp.server.fastmcp import FastMCP


def _history_items() -> list[dict]:
    """A small realistic proxy history covering every pipeline feature."""
    return [
        # 1. API list with session cookie + JSON response
        {
            "request": "GET /api/v2/projects/123e4567-e89b-12d3-a456-426614174000/branches?q=status%3Aopen&page=2 HTTP/1.1\r\n"
                        "Host: example.com\r\n"
                        "Accept: application/json\r\n"
                        "Cookie: session=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\r\n"
                        "\r\n",
            "response": "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/json\r\n"
                        "Set-Cookie: session=tok_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c; Path=/; HttpOnly\r\n"
                        "\r\n"
                        '{"data": [], "page": 2}',
            "notes": "",
        },
        # 2. Login form with credentials (redaction showcase)
        {
            "request": "POST /login HTTP/1.1\r\n"
                        "Host: example.com\r\n"
                        "Content-Type: application/x-www-form-urlencoded\r\n"
                        "\r\n"
                        "username=admin&password=Sup3rS3cretPassw0rd!&remember=1",
            "response": "HTTP/1.1 302 Found\r\n"
                        "Location: /dashboard\r\n"
                        "Set-Cookie: session=tok_9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c; HttpOnly\r\n"
                        "\r\n",
            "notes": "login flow",
        },
        # 3. Same endpoint pattern, different UUID (dedup showcase)
        {
            "request": "GET /api/v2/projects/deadbeef-cafe-babe-food-0123456789ab/branches?q=closed HTTP/1.1\r\n"
                        "Host: example.com\r\n"
                        "Accept: application/json\r\n"
                        "\r\n",
            "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
            "notes": "",
        },
        # 4. OAuth redirect with code+state in URL (query-value redaction showcase)
        {
            "request": "GET /auth/callback?code=SplxlOBezQQYIKYSTcWk&state=xyz123state456 HTTP/1.1\r\n"
                        "Host: example.com\r\n"
                        "\r\n",
            "response": "HTTP/1.1 302 Found\r\n"
                        "Location: /dashboard\r\n"
                        "Set-Cookie: session=eyJhbGciOiJIu.zI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\r\n"
                        "\r\n",
            "notes": "oauth",
        },
        # 5. Admin upload, bearer auth, multipart (priority showcase)
        {
            "request": "POST /admin/reports/42/import HTTP/1.1\r\n"
                        "Host: console.example.com\r\n"
                        "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c\r\n"
                        "Content-Type: multipart/form-data; boundary=XYZ\r\n"
                        "\r\n"
                        "--XYZ\r\n"
                        'Content-Disposition: form-data; name="file"; filename="report.csv"\r\n'
                        "\r\n"
                        "a,b,c\r\n"
                        "--XYZ--\r\n",
            "response": "HTTP/1.1 202 Accepted\r\nContent-Type: application/json\r\n\r\n"
                        '{"queued": true}',
            "notes": "",
        },
        # 6. JSON API post (body keys showcase)
        {
            "request": "POST /api/v2/search HTTP/1.1\r\n"
                        "Host: example.com\r\n"
                        "Content-Type: application/json\r\n"
                        "Cookie: session=abc123def456\r\n"
                        "\r\n"
                        '{"query": "line", "filters": {"status": "open"}, "page": 1}',
            "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                        '{"results": []}',
            "notes": "",
        },
        # 7. Static asset (different host - scope showcase)
        {
            "request": "GET /static/js/app.min.js HTTP/1.1\r\n"
                        "Host: cdn.example.net\r\n"
                        "\r\n",
            "response": "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n"
                        "console.log('hi')",
            "notes": "",
        },
        # 8. Out-of-scope host entirely
        {
            "request": "GET /collect?ids=1,2,3 HTTP/1.1\r\n"
                        "Host: analytics.thirdparty.io\r\n"
                        "\r\n",
            "response": "HTTP/1.1 204 No Content\r\n\r\n",
            "notes": "third-party tracker",
        },
        # 9. Unverified host (staging)
        {
            "request": "GET /api/v2/users?active=true HTTP/1.1\r\n"
                        "Host: staging.example.net\r\n"
                        "Cookie: session=stagingtok1234567890\r\n"
                        "\r\n",
            "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                        '{"users": []}',
            "notes": "",
        },
        # 10. User settings (numeric id)
        {
            "request": "GET /users/42/settings HTTP/1.1\r\n"
                        "Host: example.com\r\n"
                        "Cookie: session=abc\r\n"
                        "\r\n",
            "response": "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}",
            "notes": "",
        },
    ]


def build_server() -> FastMCP:
    mcp = FastMCP("Burp Suite (fake)")

    @mcp.tool()
    def get_proxy_http_history(count: int, offset: int) -> str:
        """Mimics the extension's paginated tool: drop(offset).take(count).

        Returns items joined with a blank line (each its own JSON object,
        no array wrapper), or the end sentinel when offset is past the end.
        """
        items = _history_items()
        if offset >= len(items):
            return "Reached end of items"
        page = items[offset : offset + count]
        return "\n\n".join(json.dumps(i, ensure_ascii=False) for i in page)

    @mcp.tool()
    def get_proxy_ws_history(count: int, offset: int) -> str:
        """WebSocket history - present so list_tools looks realistic; unused by the exporter."""
        return "Reached end of items"

    @mcp.tool()
    def send_http_request(url: str, method: str = "GET") -> str:
        """Present so list_tools shows non-history tools; the exporter never calls it."""
        raise NotImplementedError("the exporter never sends requests to targets")

    return mcp


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--port", type=int, default=9876)
    ap.add_argument("--host", default="127.0.0.1")
    args = ap.parse_args()
    mcp = build_server()
    # host/port must be set at construction time (Settings env fallback applies)
    mcp.settings.host = args.host
    mcp.settings.port = args.port

    # Serve both transports, like the real extension (legacy SSE + streamable):
    #   /mcp  - streamable HTTP
    #   /sse  - legacy HTTP+SSE for the SDK's sse_client
    # (the real PortSwigger extension mounts legacy SSE at "/" instead)
    import starlette.routing as sr
    from starlette.applications import Starlette

    app = Starlette(
        routes=[
            sr.Mount("/mcp", app=mcp.streamable_http_app()),
            sr.Mount("/", app=mcp.sse_app()),
        ]
    )
    print(f"fake Burp MCP server on http://{args.host}:{args.port} "
          f"(SSE at /sse, streamable HTTP at /mcp)", flush=True)

    import uvicorn

    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
