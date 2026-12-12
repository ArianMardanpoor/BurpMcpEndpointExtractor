"""Endpoint categorization via a user-editable YAML rules file.

Rules file format (``categories.yaml``)::

    categories:
      Auth:
        path_prefixes: [/login, /logout, /signin, /auth, /oauth, /session]
        keywords: [login, logout, signin, signup, register, auth, token]
      Search/Listing:
        path_prefixes: [/search, /list, /browse, /catalog]
        keywords: [search, query, find, list, browse, filter, catalog]
      ...

Matching order per endpoint:
1. regex patterns (``regexes``) - highest priority, first match wins
2. path prefixes (longest prefix wins)
3. keywords anywhere in the path (first keyword hit by rule order)
4. content-type hints (``content_types``) matched against request/response CT
5. ``default``: Uncategorized

First matching category wins; rules are evaluated in file order. Users can
add a category or new rules without touching code - just edit the YAML.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

DEFAULT_CATEGORY = "Uncategorized"

# Default rules matching the shipped categories.yaml (kept in sync there).
_DEFAULT_RULES: dict = {
    "Auth": {
        "path_prefixes": ["/login", "/logout", "/signin", "/signup", "/register", "/auth", "/oauth", "/session", "/sso", "/token", "/account/login", "/identity"],
        "keywords": ["login", "logout", "signin", "sign-in", "signup", "sign-up", "register", "auth", "oauth", "token", "session", "sso", "passwd", "password", "2fa", "mfa", "otp"],
    },
    "User/Account": {
        "path_prefixes": ["/user", "/users", "/profile", "/account", "/me", "/settings", "/members", "/customer"],
        "keywords": ["user", "profile", "account", "settings", "member", "customer", "password", "preference"],
    },
    "Search/Listing": {
        "path_prefixes": ["/search", "/find", "/list", "/browse", "/catalog", "/products", "/items", "/shop"],
        "keywords": ["search", "query", "find", "list", "browse", "catalog", "filter", "sort", "page", "products", "items", "shop", "store"],
    },
    "File Upload/Download": {
        "path_prefixes": ["/upload", "/download", "/files", "/attachments", "/media", "/documents", "/docs", "/images", "/gallery", "/import", "/export"],
        "keywords": ["upload", "download", "file", "attachment", "media", "document", "image", "gallery", "import", "export", "photo", "avatar"],
        "content_types": ["multipart/form-data"],
    },
    "Admin/Privileged": {
        "path_prefixes": ["/admin", "/manage", "/console", "/dashboard", "/control", "/internal", "/backoffice", "/cms", "/root", "/superuser"],
        "keywords": ["admin", "manage", "console", "dashboard", "control", "backoffice", "cms", "root", "superuser", "privileged", "moderate", "impersonate", "sudo"],
    },
    "API/Internal": {
        "path_prefixes": ["/api", "/internal", "/graphql", "/rpc", "/v1", "/v2", "/v3", "/rest", "/services", "/gateway"],
        "keywords": ["api", "graphql", "query", "mutation", "rpc", "endpoint", "internal", "gateway", "service"],
    },
    "WebSocket": {
        "path_prefixes": ["/ws", "/websocket", "/socket", "/sockjs", "/socket.io", "/wss"],
        "keywords": ["websocket", "socket", "sockjs", "wss", "ws", "realtime", "real-time", "streaming"],
    },
    "Static/Third-party": {
        "path_prefixes": ["/static", "/assets", "/public", "/cdn", "/favicon", "/robots", "/sitemap", "/vendor", "/dist", "/build", "/js", "/css", "/fonts"],
        "keywords": ["static", "assets", "cdn", "favicon", "robots", "sitemap", "vendor", "dist", "build", "jquery", "bootstrap", "googleapis", "gstatic", "doubleclick", "analytics", "fonts", "polyfill", "manifest"],
    },
}


@dataclass
class CategoryRule:
    name: str
    path_prefixes: list[str] = field(default_factory=list)
    keywords: list[str] = field(default_factory=list)
    regexes: list[str] = field(default_factory=list)
    content_types: list[str] = field(default_factory=list)
    # order as loaded; lower = higher priority
    order: int = 0
    _compiled: list[re.Pattern] = field(default_factory=list)

    def compile(self) -> "CategoryRule":
        self._compiled = []
        for rx in self.regexes:
            try:
                self._compiled.append(re.compile(rx))
            except re.error:
                continue  # invalid user regex: skip it, keep going
        return self


@dataclass
class Categorizer:
    rules: list[CategoryRule] = field(default_factory=list)

    # ---- loading --------------------------------------------------------

    @classmethod
    def from_config(cls, cfg: dict) -> "Categorizer":
        """Build from a parsed categories.yaml structure."""
        cats = cfg.get("categories", cfg) if isinstance(cfg, dict) else {}
        rules: list[CategoryRule] = []
        order = 0
        for name, spec in cats.items():
            if not isinstance(spec, dict):
                continue
            rule = CategoryRule(
                name=str(name),
                path_prefixes=[str(p) for p in spec.get("path_prefixes", []) or []],
                keywords=[str(k).lower() for k in spec.get("keywords", []) or []],
                regexes=[str(r) for r in spec.get("regexes", []) or []],
                content_types=[str(c).lower() for c in spec.get("content_types", []) or []],
                order=order,
            )
            rules.append(rule.compile())
            order += 1
        return cls(rules=rules)

    @classmethod
    def load(cls, path: Optional[str]) -> "Categorizer":
        """Load from YAML; fall back to built-in defaults when missing/invalid."""
        if path:
            import yaml

            try:
                with open(path, "r", encoding="utf-8") as fh:
                    cfg = yaml.safe_load(fh) or {}
            except FileNotFoundError:
                print(f"[categorizer] scope file not found: {path} - using built-in defaults")
                return cls.defaults()
            except yaml.YAMLError as e:
                print(f"[categorizer] invalid YAML in {path}: {e} - using built-in defaults")
                return cls.defaults()
            return cls.from_config(cfg)
        return cls.defaults()

    @classmethod
    def defaults(cls) -> "Categorizer":
        return cls.from_config({"categories": _DEFAULT_RULES})

    # ---- matching -------------------------------------------------------

    def categorize(self, path: str, request_ct: str = "", response_ct: str = "") -> str:
        """Return the category name for one endpoint.

        ``path`` is the *normalized* pattern (e.g. ``/projects/{id}/branches``);
        matching still works on raw paths.
        """
        p = (path or "").lower()
        rct = (request_ct or "").lower()
        sct = (response_ct or "").lower()

        # 1. regexes (highest priority)
        for rule in self.rules:
            for rx in rule._compiled:
                if rx.search(p):
                    return rule.name

        # 2. longest path prefix
        best: Optional[tuple[int, str]] = None  # (len, category)
        for rule in self.rules:
            for prefix in rule.path_prefixes:
                pl = prefix.lower()
                if p == pl or p.startswith(pl):
                    cand = (len(pl), rule.name)
                    if best is None or cand[0] > best[0]:
                        best = cand
        if best:
            return best[1]

        # 3. keywords anywhere in path (rule order = priority).
        #    Word-boundary matching so "jquery" does NOT trip the "query"
        #    keyword and "rapid" does not trip "api".
        for rule in self.rules:
            for kw in rule.keywords:
                if kw and re.search(rf"\b{re.escape(kw)}\b", p):
                    return rule.name

        # 4. content-type hints
        for rule in self.rules:
            for ct in rule.content_types:
                if ct and (ct in rct or ct in sct):
                    return rule.name
        return DEFAULT_CATEGORY

    def categorize_endpoint(self, ep) -> None:
        """Assign ``ep.category`` in place from its pattern + content types."""
        req_ct = ", ".join(sorted(ep.request_content_types)) if ep.request_content_types else ""
        resp_ct = ", ".join(sorted(ep.response_content_types)) if ep.response_content_types else ""
        ep.category = self.categorize(ep.pattern, req_ct, resp_ct)


def categorize_all(categorizer: Categorizer, endpoints: list) -> dict[str, int]:
    """Categorize every endpoint; return counts per category (incl. zero rows
    for categories that matched nothing - useful for report summaries)."""
    counts: dict[str, int] = {}
    for ep in endpoints:
        categorizer.categorize_endpoint(ep)
        counts[ep.category] = counts.get(ep.category, 0) + 1
    return counts
