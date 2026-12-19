"""The decode-to-run flow survives a name its own lookup already resolved.

Nested arrow callbacks that reuse the same parameter names (`reduce((a, b) => ...)` with
`b.flatMap((a) => ...)` inside) made the held-value lookup resolve a later name while it was
still going through the names of one read, and then look that name up a second time. The scan
of the whole file stopped with a KeyError instead of a report (a published npm package and four
GitHub repositories in the nightly catalog prescan). The sample below is that shape cut down to
one line; it decodes nothing real and runs nothing.
"""

from __future__ import annotations

from skilltotal.file_index import FileIndex
from skilltotal.scanners.obfuscation import ObfuscationScanner

REENTRY = "setTimeout(name).reduce((a,b)=>Buffer.from('base64');(a b).map((name)=>b.flatMap((a)=>"


def _scan(tmp_path, text: str):
    (tmp_path / "index.js").write_text(text, encoding="utf-8")
    return ObfuscationScanner().scan(FileIndex.build(tmp_path))


def test_a_name_resolved_by_a_nested_read_does_not_stop_the_scan(tmp_path):
    result = _scan(tmp_path, REENTRY)
    assert result is not None


def test_the_same_shape_in_a_longer_bundle_still_scans(tmp_path):
    padding = "const keep = [1, 2, 3].map((x) => x * 2);\n" * 50
    result = _scan(tmp_path, padding + REENTRY + "\n" + padding)
    assert result is not None
