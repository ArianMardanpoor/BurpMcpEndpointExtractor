"""Host scope classification.

Each endpoint host is marked ``in-scope``, ``unverified`` or
``out-of-scope``:
* ``in_scope_hosts``  - patterns (exact hosts, wildcards like ``*.example.com``,
                         or regex) the user explicitly trusts
* ``unverified_hosts`` - hosts seen in traffic but not yet confirmed; kept in
                         reports but flagged
* anything else         - ``out-of-scope``; excluded from reports unless
                         ``--include-out-of-scope`` is set

Config comes from a YAML file (``--scope-file``) with::

    in_scope:
      - example.com
      - "*.internal.example.com"
    unverified:
      - staging.example.net
    # optional: regex: true per entry is NOT supported - use shell-style
    # wildcards instead. ``fnmatch`` semantics.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class ScopeConfig:
    in_scope: list[str] = field(default_factory=list)
    unverified: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict) -> "ScopeConfig":
        in_scope = [str(h).lower() for h in (data.get("in_scope") or data.get("in-scope") or [])]
        unverified = [str(h).lower() for h in (data.get("unverified") or [])]
        return cls(in_scope=in_scope, unverified=unverified)

    @classmethod
    def load(cls, path: str) -> "ScopeConfig":
        """Load from a YAML file; empty config if the file is missing."""
        import yaml

        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        except FileNotFoundError:
            return cls()
        if not isinstance(data, dict):
            return cls()
        return cls.from_dict(data)


def _match_host(host: str, pattern: str) -> bool:
    """Shell-style wildcard match, case-insensitive, port-stripped."""
    h = (host or "").lower().split(":")[0]
    p = (pattern or "").lower().split(":")[0]
    if not h or not p:
        return False
    if p == h:
        return True
    # fnmatch treats [] specially; hosts rarely contain those, acceptable
    return fnmatch.fnmatchcase(h, p)


def classify_host(host: str, config: ScopeConfig) -> str:
    """Return ``in-scope`` / ``unverified`` / ``out-of-scope`` for a host."""
    for pattern in config.in_scope:
        if _match_host(host, pattern):
            return "in-scope"
    for pattern in config.unverified:
        if _match_host(host, pattern):
            return "unverified"
    return "out-of-scope"


def apply_scope(
    endpoints: list,
    config: ScopeConfig,
    include_out_of_scope: bool = False,
) -> tuple[list, dict[str, int]]:
    """Set ``scope_status``/``in_scope``/``unverified`` on each endpoint.

    Returns ``(kept_endpoints, counts)`` where counts maps each status to the
    number of endpoints with it. Out-of-scope endpoints are dropped from the
    returned list unless ``include_out_of_scope`` is True (they still get
    their status set first, so the JSON export can include them).
    """
    counts = {"in-scope": 0, "unverified": 0, "out-of-scope": 0}
    kept: list = []
    for ep in endpoints:
        status = classify_host(ep.host, config)
        ep.scope_status = status
        ep.in_scope = status == "in-scope"
        ep.unverified = status == "unverified"
        counts[status] += 1
        if status != "out-of-scope" or include_out_of_scope:
            kept.append(ep)
    return kept, counts
