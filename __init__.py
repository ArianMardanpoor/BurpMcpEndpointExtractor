"""burp_export: Burp Suite proxy-history -> structured endpoint data.

Standalone CLI that reads Burp's proxy HTTP history through the official
MCP Server extension (HTTP+SSE) and exports categorized endpoint reports.
Read-only with respect to the target application.
"""

from __future__ import annotations

__version__ = "1.0.0"

from .models import (  # noqa: F401  (re-exports for library users)
    CapturedExchange,
    Endpoint,
    RawHistoryItem,
    RequestInfo,
    ResponseInfo,
)
