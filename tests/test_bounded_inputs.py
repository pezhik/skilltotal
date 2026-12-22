"""Small crafted inputs that used to take minutes. The limits are generous: each input took far
longer before, and takes a fraction of a second now."""

from __future__ import annotations

import io
import tarfile
import time
import zipfile

import pytest

from skilltotal import collector
from skilltotal.collector import CollectionError, SizeLimitError, _PortableNames
from skilltotal.config import ConfigError, load_config
from skilltotal.engine import analyze_directory
from skilltotal.models import Component

LIMIT_S = 20.0


def _timed(call):
    start = time.monotonic()
    result = call()
    assert time.monotonic() - start < LIMIT_S
    return result


@pytest.mark.parametrize("name", ["SKILL.md", "a.py", "a.js", "a.sh"])
def test_a_long_run_of_carriage_returns(tmp_path, name):
    (tmp_path / name).write_bytes(b"x\n" + b"\r" * 120_000)
    _timed(lambda: analyze_directory(tmp_path, Component(name="c", type="local", source="c")))


@pytest.mark.parametrize("line", [
    ".".join(["a"] * 100_000) + " = 1", "[" + ".".join(["a"] * 100_000) + "]",
    ".".join(['"a"'] * 60_000) + " = 1", "x = {" + ".".join(["a"] * 100_000) + " = 1}"])
def test_a_config_with_an_endless_key(tmp_path, line):
    path = tmp_path / ".skilltotal.toml"
    path.write_text(line + "\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        _timed(lambda: load_config(path))


def test_a_config_too_large_for_one(tmp_path):
    path = tmp_path / ".skilltotal.toml"
    path.write_text("#" * 300_000, encoding="utf-8")
    with pytest.raises(ConfigError, match="too large"):
        load_config(path)


def test_an_ordinary_config_with_many_dots_loads(tmp_path):
    path = tmp_path / ".skilltotal.toml"
    globs = [f"docs/v{n}.{n}.{n}/*.min.js" for n in range(40)]
    path.write_text(
        "# e.g. a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r.s\r\nexclude = ["
        + ", ".join(f'"{g}"' for g in globs) + "]\r\n", encoding="utf-8", newline="")
    assert load_config(path).exclude == globs


@pytest.mark.parametrize("name", ["a/" * 30_000 + "x", "a" * 5000, "a\\" * 300 + "x"])
@pytest.mark.parametrize("kind", ["zip", "tar"])
def test_an_archive_with_an_endless_name(tmp_path, name, kind):
    raw, dest = io.BytesIO(), tmp_path / "out"
    dest.mkdir()
    if kind == "zip":
        with zipfile.ZipFile(raw, "w") as zf:
            zf.writestr(name, "x")
        extract = collector._safe_extract_zip
    else:
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tf:
            info = tarfile.TarInfo(name)
            info.size = 1
            tf.addfile(info, io.BytesIO(b"x"))
        extract = collector._safe_extract_tar
    with pytest.raises(CollectionError):
        _timed(lambda: extract(raw.getvalue(), dest))
    assert list(dest.iterdir()) == []


def test_folders_that_only_names_imply_are_counted(monkeypatch):
    monkeypatch.setattr(collector, "_MAX_ARCHIVE_MEMBERS", 50)
    names = _PortableNames(zip_names=False)
    with pytest.raises(SizeLimitError):
        for number in range(10):
            names.add(f"{number}/" + "d/" * 10 + "x", False)


def test_names_that_collide_are_still_refused():
    for pair in ([("a/B.txt", False), ("a/b.txt", False)], [("a", False), ("a/b", False)],
                 [("a/b", False), ("A", False)], [("a/b/c", False), ("a/B", False)]):
        names = _PortableNames(zip_names=False)
        with pytest.raises(CollectionError):
            for name, is_dir in pair:
                names.add(name, is_dir)
    names = _PortableNames(zip_names=False)
    for name, is_dir in (("a", True), ("A", True), ("a/b", False), ("a/c", False), ("ab", False)):
        names.add(name, is_dir)
