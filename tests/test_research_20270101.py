"""A decode kept in a helper function's local, or in an arrow function's body, then run."""

from __future__ import annotations

from pathlib import Path

from skilltotal import engine
from skilltotal.collector import detect_component

BANNER = "// FIXTURE ONLY - synthetic detection test sample, not real malware\n"
BLOB = "KSJ5bG5vLWVydXR4aWYiKGdvbC5lbG9zbm9j"


def _ids(root: Path, source: str) -> set[str]:
    (root / "package.json").write_text(
        '{"name": "fixture-helper", "version": "1.0.0", "main": "index.js"}', encoding="utf-8"
    )
    (root / "index.js").write_text(BANNER + source, encoding="utf-8")
    report = engine.analyze_directory(root, detect_component(root, source=str(root)))
    for f in report.findings:
        assert f.evidence
    return {f.id for f in report.findings}


def test_local_returned_reshaped_then_run(tmp_path: Path) -> None:
    src = (
        "function unpack(b) {\n  const raw = atob(b);\n"
        '  return raw.split("").reverse().join("");\n}\n'
        f'const stage = unpack("{BLOB}");\neval(stage);\n'
    )
    assert "ST-OBF-DECODE-EXEC" in _ids(tmp_path, src)


def test_local_returned_run_directly(tmp_path: Path) -> None:
    src = f'function unpack(b) {{ const raw = atob(b); return raw; }}\neval(unpack("{BLOB}"));\n'
    assert "ST-OBF-DECODE-EXEC" in _ids(tmp_path, src)


def test_arrow_body_decode_stored_then_run(tmp_path: Path) -> None:
    src = f'const unpack = (b) => atob(b);\nconst stage = unpack("{BLOB}");\neval(stage);\n'
    assert "ST-OBF-DECODE-EXEC" in _ids(tmp_path, src)


def test_helper_result_only_displayed_is_quiet(tmp_path: Path) -> None:
    src = (
        "function label(b) {\n  const raw = atob(b);\n"
        '  return raw.split("").reverse().join("");\n}\n'
        'const title = label("b2xsZWg=");\nconsole.log(title);\neval("1 + 1");\n'
    )
    assert "ST-OBF-DECODE-EXEC" not in _ids(tmp_path, src)


def test_arrow_decode_displayed_is_quiet(tmp_path: Path) -> None:
    src = (
        'const label = (b) => atob(b);\nconst title = label("b2xsZWg=");\n'
        'document.title = title;\neval("2 + 2");\n'
    )
    assert "ST-OBF-DECODE-EXEC" not in _ids(tmp_path, src)
