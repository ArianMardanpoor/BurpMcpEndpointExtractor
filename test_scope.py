"""Tests for burp_export.scope: in-scope / unverified / out-of-scope."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from burp_export.scope import ScopeConfig, apply_scope, classify_host  # noqa: E402


class TestClassifyHost:
    def test_exact_in_scope(self):
        cfg = ScopeConfig(in_scope=["example.com"], unverified=["staging.example.net"])
        assert classify_host("example.com", cfg) == "in-scope"
        assert classify_host("EXAMPLE.com", cfg) == "in-scope"  # case-insensitive

    def test_wildcard_in_scope(self):
        cfg = ScopeConfig(in_scope=["*.internal.example.com"])
        assert classify_host("api.internal.example.com", cfg) == "in-scope"
        assert classify_host("deep.sub.internal.example.com", cfg) == "in-scope"
        assert classify_host("internal.example.com", cfg) == "out-of-scope"  # * needs a sub
        assert classify_host("evilexample.com", cfg) == "out-of-scope"

    def test_unverified(self):
        cfg = ScopeConfig(unverified=["staging.example.net"])
        assert classify_host("staging.example.net", cfg) == "unverified"

    def test_out_of_scope_default(self):
        cfg = ScopeConfig()
        assert classify_host("anything.org", cfg) == "out-of-scope"

    def test_port_stripped(self):
        cfg = ScopeConfig(in_scope=["example.com:443"])
        assert classify_host("example.com:8443", cfg) == "in-scope"  # ports dropped both sides


class TestFromDict:
    def test_both_spellings(self):
        cfg = ScopeConfig.from_dict({
            "in_scope": ["a.com"],
            "unverified": ["b.com"],
        })
        assert cfg.in_scope == ["a.com"]
        assert cfg.unverified == ["b.com"]

    def test_hyphen_key(self):
        cfg = ScopeConfig.from_dict({"in-scope": ["a.com"], "unverified": []})
        assert cfg.in_scope == ["a.com"]

    def test_load_yaml(self, tmp_path):
        f = tmp_path / "scope.yaml"
        f.write_text(
            "in_scope:\n  - example.com\nunverified:\n  - stg.example.net\n",
            encoding="utf-8",
        )
        cfg = ScopeConfig.load(str(f))
        assert cfg.in_scope == ["example.com"]
        assert cfg.unverified == ["stg.example.net"]


class TestApplyScope:
    def _ep(self, host):
        class Ep:
            pass

        ep = Ep()
        ep.host = host
        ep.scope_status = ""
        ep.in_scope = False
        ep.unverified = False
        return ep

    def test_partition_and_counts(self):
        cfg = ScopeConfig(in_scope=["example.com"], unverified=["stg.example.net"])
        eps = [self._ep("example.com"), self._ep("stg.example.net"), self._ep("other.org")]
        kept, counts = apply_scope(eps, cfg, include_out_of_scope=False)
        assert counts == {"in-scope": 1, "unverified": 1, "out-of-scope": 1}
        assert [e.host for e in kept] == ["example.com", "stg.example.net"]  # oos dropped
        assert kept[0].in_scope and kept[1].unverified

    def test_include_out_of_scope(self):
        cfg = ScopeConfig(in_scope=["example.com"])
        eps = [self._ep("example.com"), self._ep("other.org")]
        kept, counts = apply_scope(eps, cfg, include_out_of_scope=True)
        assert len(kept) == 2
        assert counts["out-of-scope"] == 1
        assert eps[1].scope_status == "out-of-scope"  # status still stamped
