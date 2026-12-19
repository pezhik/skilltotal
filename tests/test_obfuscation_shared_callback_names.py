"""Callbacks that share a parameter name must not crash the decode-origin tracking.

Nested `.sort((a, b) => ...)` / `.reduce((a, b) => ...)` callbacks in one file made the
obfuscation scanner resolve the same pending parameter twice (the inner resolution took it first)
and the whole scan failed with a KeyError. Ordinary library code has this shape.
"""
from __future__ import annotations

from pathlib import Path

from skilltotal.engine import analyze_directory
from skilltotal.models import Component, RiskLevel

SHARED_NAMES = """\
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function call(method, { tries = 3 } = {}) {
  for (let i = 0; i < tries; i++) {
    if (i) {
    id, label: r.label, count: r.items.size,
  })).filter((r) => keep(r.id)).sort((a, b) => b.count - a.count);
  const total = (f) => rows.reduce((a, b) => a + f(b), 0);
  const bytes = Buffer.from(reply.value.data[0], 'base64');
        .sort((a, b) => b[1] - a[1]).slice(0, 10).map(([label, n]) => ({ label, n })),
      .sort((a, b) => b.shared - a.shared)
      .flatMap((a) => a.words.map((w) => w.label));
"""


def test_nested_callbacks_sharing_a_parameter_name_do_not_crash(tmp_path: Path) -> None:
    (tmp_path / "client.js").write_text(SHARED_NAMES, encoding="utf-8")
    report = analyze_directory(tmp_path, Component(name="shared-names", type="directory",
                                                   source=str(tmp_path)))
    assert report.risk_level == RiskLevel.LOW
