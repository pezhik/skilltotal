"""Offline, deterministic tests for the MCP-registry client behind the survey harness."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

_DM = Path(__file__).parent / "manual_eval" / "discover_mcp.py"
_spec = importlib.util.spec_from_file_location("discover_mcp", _DM)
dm = importlib.util.module_from_spec(_spec)
sys.modules["discover_mcp"] = dm  # register before exec so dataclass annotations resolve
_spec.loader.exec_module(dm)


# --- normalize_entry -------------------------------------------------------------------------


def test_hygiene_rejects_traversal_shaped_identifiers():
    """`.` and `/` are legal in scoped npm names, so the pattern alone let `..` through.

    Not exploitable (collector.npm_package_spec refuses traversal, so the candidate never
    resolves), but this gate advertises that it stops local paths, and no real npm/PyPI/GitHub
    name contains `..`.
    """
    for bad in ("npm:../../etc/passwd", "pypi:../x", "https://github.com/o/../../etc"):
        assert not dm.hygiene_ok(dm.Candidate(bad, "npm", "mcp", "x")), bad
    for good in ("npm:@scope/pkg-mcp", "pypi:mcp-srv", "https://github.com/owner/repo"):
        assert dm.hygiene_ok(dm.Candidate(good, "npm", "mcp", "x")), good


def test_normalize_prefers_npm_package():
    item = {
        "server": {
            "name": "com.x/remote-filesystem",
            "packages": [{"registryType": "npm", "identifier": "remote-fs-mcp", "version": "1"}],
        }
    }
    c = dm.normalize_entry(item)
    assert (c.source, c.ecosystem, c.type, c.name) == (
        "npm:remote-fs-mcp",
        "npm",
        "mcp",
        "remote-filesystem",
    )


def test_normalize_pypi_package():
    item = {
        "server": {
            "name": "io.github.o/srv",
            "packages": [{"registryType": "pypi", "identifier": "mcp-srv", "version": "1"}],
        }
    }
    c = dm.normalize_entry(item)
    assert c.source == "pypi:mcp-srv"
    assert (c.ecosystem, c.type, c.name) == ("pypi", "mcp", "srv")


def test_normalize_falls_back_to_github_repo():
    item = {
        "server": {
            "name": "io.github.o/srv",
            "repository": {"url": "https://github.com/o/srv", "source": "github"},
        }
    }
    c = dm.normalize_entry(item)
    assert (c.source, c.ecosystem, c.type) == ("https://github.com/o/srv", "git", "mcp")


def test_normalize_skips_when_no_usable_coordinate():
    remotes = {"server": {"name": "x/y", "remotes": [{"type": "sse", "url": "https://h"}]}}
    oci = {"server": {"name": "x/y", "packages": [{"registryType": "oci", "identifier": "img"}]}}
    assert dm.normalize_entry(remotes) is None
    assert dm.normalize_entry(oci) is None
    assert dm.normalize_entry({"server": {}}) is None
    assert dm.normalize_entry({}) is None


# --- hygiene ---------------------------------------------------------------------------------


def test_hygiene_allowlist_accepts_clean_and_rejects_malformed():
    assert dm.hygiene_ok(dm.Candidate("npm:safe-pkg", "npm", "mcp", "safe"))
    assert dm.hygiene_ok(dm.Candidate("pypi:safe_pkg", "pypi", "mcp", "safe"))
    assert dm.hygiene_ok(dm.Candidate("npm:@scope/pkg", "npm", "mcp", "pkg"))
    assert dm.hygiene_ok(dm.Candidate("https://github.com/owner/repo", "git", "mcp", "repo"))
    assert not dm.hygiene_ok(dm.Candidate("npm:bad name", "npm", "mcp", "bad"))  # whitespace
    assert not dm.hygiene_ok(dm.Candidate("file:///etc/passwd", "git", "mcp", "x"))


# --- fetch_registry --------------------------------------------------------------------------


class _Page:
    def __init__(self, payload: dict):
        self._body = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self) -> bytes:
        return self._body


def _serve(monkeypatch, pages: int) -> list[str]:
    """A fake registry of ``pages`` one-entry pages; returns the URLs that were requested."""
    urls: list[str] = []

    def urlopen(req, timeout=None):
        urls.append(req.full_url)
        n = len(urls)
        return _Page({
            "servers": [{"server": {"name": f"s{n}"}}],
            "metadata": {"nextCursor": f"s{n}:1.0.0"} if n < pages else {},
        })

    monkeypatch.setattr(dm.urllib.request, "urlopen", urlopen)
    return urls


def test_fetch_registry_reads_every_page_until_the_list_ends(monkeypatch):
    urls = _serve(monkeypatch, pages=3)
    items = dm.fetch_registry(max_pages=10, latest_only=True, complete=True)
    assert [it["server"]["name"] for it in items] == ["s1", "s2", "s3"]
    assert all("version=latest" in u and "limit=100" in u for u in urls)
    assert "cursor=s1%3A1.0.0" in urls[1]  # the cursor is sent encoded


def test_fetch_registry_lists_all_versions_unless_asked_for_the_latest(monkeypatch):
    urls = _serve(monkeypatch, pages=1)
    dm.fetch_registry(max_pages=5)
    assert "version=" not in urls[0]


def test_fetch_registry_cut_short_is_an_error_when_the_whole_list_is_required(monkeypatch):
    """A survey must not report on the first part of the alphabet as if it were the registry."""
    _serve(monkeypatch, pages=5)
    with pytest.raises(dm.RegistryListTruncated):
        dm.fetch_registry(max_pages=2, complete=True)
    _serve(monkeypatch, pages=5)
    assert len(dm.fetch_registry(max_pages=2)) == 2  # a bounded sample stays a sample
