"""The TOML reader Python 3.10 uses for ``.skilltotal.toml``: it answers as ``tomllib`` does, and no
file makes it slow."""

from __future__ import annotations

import random
import time

import pytest

from skilltotal import config
from skilltotal.config import CONFIG_NAME, ConfigError, load_config, user_min_age
from skilltotal.toml_reader import loads

TEXTS = [
    "", "# only a comment", 'a = "x" # c', "a=1\n\n\tb = 2", '"a b" = 1\n\'c.d\' = 2\n"" = 3',
    'a . b . "c" = 1\na.b.d = 2', "1 = 1\n-_ = 2",
    # Strings.
    r'a = "\"\\\b\t\n\f\r\u00e9\U0001F600"', r"a = 'C:\ci\x'", 'a = """\nx\n"y" ""z""""',
    'a = """x \\\n\n   y"""', "a = '''\n'x' ''y'''''", 'a = """"""', "a = ''",
    # Numbers, dates and the rest.
    "a = [0, +1, -2, 1_000, 0xF_f, 0o17, 0b10]", "a = [1.5, -0.0, 1e3, 1_0.2_5E-1, inf, -inf]",
    "a = [true, false]", "a = [2024-02-29, 10:20:30.5, 2024-01-01 10:20:30.1234567Z]",
    "a = 2024-01-01T10:20:30-01:30",
    # Lists and tables.
    'a = [ # one\n  "x", # two ]\n\n  "y",\n]', "a = []\nb = [[], [1, [2]]]", "a = [{b = 1}, {}]",
    "a = {}\nb = { c = 1, d.e = 2, d.f = { g = [\n1] } }",
    "[a]\nx = 1\n[ b . 'c' ] # d\ny = 2\n[b]\nz = 3", "[a.b.c]\nx = 1\n[a]\nb.d = 2",
    "a.b.c = 1\n[a.b.d]\ne = 2",
    # Not TOML.
    "a", "a =", "a = x", "= 1", "a = 1 b = 2", 'a = "x', "a = 'x", 'a = "x\ny"', 'a = """x', "[a",
    "[]", "[a]]", "[a] b = 1", "[a.]", "a. = 1", "é = 1", "a = [1", "a = [1 2]", "a = [,]",
    "a = {b = 1", "a = {b = 1,}", "a = {b = 1\n}", "a = {b}", "a: 1", r'a = "\x"', r'a = "\ud800"',
    r'a = "\U00110000"', 'a = """\\ x"""', "a = 01", "a = 1__0", "a = 1_", "a = 1.", "a = .5",
    "a = +0x1", "a = 2023-02-29", "a = 24:00:00", "a = True", "a = \u0661", "a = 1 \x07",
    "a = '\x00'", "a\u00a0= 1", '"""a""" = 1',
    # Written twice.
    "a = 1\na = 2", "a = 1\n[a]", "a = 1\na.b = 2", "[a]\n[a]", "a.b = 1\n[a]", "a = {}\na.b = 1",
    "a = {}\n[a.b]", "a = [{}]\n[a.b]", "[a.b]\n[a]\nb.c = 1", "a.b = 1\n[c]\n[a]",
    "a = {b = 1, b = 2}", "a = {b = {}, b.c = 2}", "a = {b.c = 1}\n[a.b]",
]


def _outcome(read, text: str) -> str:
    try:
        return repr(read(text))
    except ValueError:
        return "error"


@pytest.mark.parametrize("text", TEXTS)
def test_it_answers_as_tomllib(text):
    tomllib = pytest.importorskip("tomllib")
    assert _outcome(loads, text) == _outcome(tomllib.loads, text)


PIECES = [
    "a", "b", '"a"', "'b'", ".", ".", "=", "=", "=", " ", "\n", "\n", "[", "]", "{", "}", ",", "#c",
    '"x"', '"""', "'''", '"', "'", "\\", "\\n", "\\u0041", "1", "0", "-1", "1_0", "1.5", "1e3",
    "true", "2024-01-01", "10:00:00", "\t", "\\\n", "\x07", "\u00e9", "yes",
    "\n[a]\n", "\n[a.b]\n", "\n[b]\n", "\na.b = 1\n", "\na.b.c = 2\n", "\nb = {a.b = 1, a.c = 2}\n",
    "\nb.a = 2\n", "\nc = [1, [2], {a = 1}]\n", "\n[c.x]\n",
]


def test_it_answers_as_tomllib_on_random_text():
    tomllib = pytest.importorskip("tomllib")
    pick = random.Random(7)
    for _ in range(20_000):
        text = "".join(pick.choices(PIECES, k=pick.randint(1, 8)))
        if "[[" not in text:
            assert _outcome(loads, text) == _outcome(tomllib.loads, text), text


def test_an_array_of_tables_is_an_error():
    with pytest.raises(ValueError, match="array of tables .*line 2"):
        loads("a = 1\n[[b]]\n")


HOSTILE = [  # a start, what is repeated up to the largest config, an end
    ("", "\n", ""), ("", "\n", "x"), ("", " \n", "x"), ("[", " ", ""), ("[", "\n", ""),
    ("[policy", " ", ""), ("[policy]\n", "\n", "x"), ("[policy]", " ", "x"), ("", "[", ""),
    ("", "[ ", ""), ("", "[\n", ""), ("", "[policy]\n", ""), ("fail_on = ", " ", "x"),
    ("fail_on =", " ", "\nx"), ("fail_on_score = ", "1", "x"), ("exclude = [", "\n", ""),
    ("exclude = [", "[", ""), ("exclude = ", "{a = ", ""), ("exclude = [", '"a",', ""),
    ("baseline = ", '"', ""), ('baseline = """', '""\\', ""), ('baseline = "', "\\\\", ""),
    ("baseline = '''", "''\n", ""), ('baseline = """', "\\ ", ""), ("#", "#", "\nx"),
    ("x", "min", ""), ("", "a ", ""), ("", "a:", ""), ("", "a\n", ""), ("", "policy ", ""),
    ("policy", " ", "x"), ("policy = {", ' "ST-A" = "warn",', ""), ("policy.", "'", ""),
    ("", "\\u", ""), ("", "\u2003", "x"), ("a", "-", ""), ("", "[a]\n", ""),
    ("[policy]\n", "a", ""),
]
CPU_LIMIT_S = 15.0


@pytest.mark.parametrize("parser", ["tomllib", "fallback"])
@pytest.mark.parametrize("start, unit, end", HOSTILE)
def test_a_crafted_config_of_the_largest_size_is_read_in_seconds(start, unit, end, parser, tmp_path,
                                                                 monkeypatch):
    """By processor time, so a busy machine does not matter. The reader before this one took 10 s
    for ``[`` and 2,000 spaces, and eight times as long for twice as many."""
    if parser == "fallback":
        monkeypatch.setattr(config, "tomllib", None)
    elif config.tomllib is None:
        pytest.skip("no tomllib on this Python")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    size = config._MAX_CONFIG_BYTES
    count = (size - len((start + end).encode())) // len(unit.encode())
    path = tmp_path / CONFIG_NAME
    path.write_bytes((start + unit * count + end).encode())
    for read in (load_config, lambda _: user_min_age([])):
        began = time.process_time()
        try:
            read(path)
        except ConfigError as exc:
            assert "too large" not in str(exc)
        assert time.process_time() - began < CPU_LIMIT_S
