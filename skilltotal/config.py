"""Optional project configuration — ``.skilltotal.toml``.

A small, optional convenience for CI adoption: a project can commit fail thresholds,
path excludes, and per-rule ignores instead of repeating CLI flags. Stdlib only (tomllib on
3.11+, a minimal regex fallback on 3.10). CLI flags always override config values.

Recognized top-level keys:
    fail_on        = "low" | "medium" | "high" | "critical"
    fail_on_score  = <int 0-100>
    fail_on_unanalyzed = true | false  # fail when a file, or part of one, was not analyzed
    exclude        = ["glob/*", ...]   # path globs (posix, relative to the component root)
    ignore         = ["ST-RULE-ID", ...]
    baseline       = "path/to/baseline.json"

Per-rule policy (reviewable, lives in the repo — no dashboard or account needed):
    [policy]
    "ST-SHELL-PIPE-EXEC" = "block"    # gate trips (exit 2) whenever this rule fires
    "ST-DESERIALIZE-PY"  = "warn"     # reported, but exempt from the fail_on severity gate
    "ST-SENS-WORD"       = "ignore"   # suppressed entirely (same effect as `ignore`)

The shortest age of a release that `guard` and the Claude Code install hook let through. Read from
``~/.skilltotal.toml`` only (see ``user_min_age``), an error in any other config:
    [policy]
    min_age = "7d"                    # days (d), hours (h) or weeks (w); off when absent

`block` overrides severity thresholds (it trips even with no `fail_on` configured, also for a
capability rule, which the severity gate never counts on its own); `warn`
is an explicit accept-but-show (the finding stays in the report and still counts toward the
risk score / `fail_on_score`).

A config that cannot be read as written is an error, never an empty config: invalid TOML, an
unknown key (a typo such as `fail_onn`), a value of the wrong kind or out of range (`fail_on =
"hgih"`, `fail_on_score = 200`) and an unknown policy action all raise ``ConfigError``, which
the CLI reports with exit code 1. Read any other way, a typo would turn a CI gate off. The same
holds for a rule id in `ignore` or `[policy]` that no rule has (`ST-SHEL-PY`): the entry would
silently do nothing.

A relative `baseline` path is read relative to the config file, not to the current directory.
"""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]

from skilltotal.release_age import parse_age
from skilltotal.untrusted_path import is_network_or_device

CONFIG_NAME = ".skilltotal.toml"
_LEVELS = frozenset({"low", "medium", "high", "critical"})
_POLICY_ACTIONS = frozenset({"block", "warn", "ignore"})
_KEYS = ("fail_on", "fail_on_score", "fail_on_unanalyzed", "exclude", "ignore", "baseline",
         "policy")


# A config is a few lines; the parsers take quadratic time on some crafted ones (a 100 KB dotted
# key: a minute), and the file may come with the repository being scanned. The Python 3.10
# fallback is a set of regexes, slow on long blank runs too, so it reads less.
_MAX_CONFIG_BYTES = 256 * 1024 if tomllib is not None else 16 * 1024
_MAX_LINE_DOTS = 16
_TOML_TEXT = re.compile(r'''"(?:[^"\\\n]|\\.)*"?|'[^'\n]*'?|#[^\n]*''')
# A string, a comment or a bare name, and whether an = follows. Any character outside ASCII counts
# as part of a name: a letter of another alphabet, an invisible one, U+FFFD for undecodable bytes.
_WRITTEN_KEY = re.compile(rf"({_TOML_TEXT.pattern}|(?<![\w\x80-\U0010ffff-])"
                          r"[A-Za-z_\x80-\U0010ffff][\w\x80-\U0010ffff-]*)([ \t]*=)?")


class ConfigError(ValueError):
    """A config that would switch a gate off by mistake if read leniently: reported, never read
    as off."""


@dataclass
class Config:
    """Resolved project configuration (all fields optional)."""

    fail_on: str | None = None
    fail_on_score: int | None = None
    fail_on_unanalyzed: bool = False
    exclude: list[str] = field(default_factory=list)
    ignore: list[str] = field(default_factory=list)
    baseline: str | None = None
    # Per-rule gate actions: rule id -> "block" | "warn" | "ignore".
    policy: dict[str, str] = field(default_factory=dict)
    # ``[policy] min_age``: read by guard and the install hook, from the user's own file only.
    min_age: timedelta | None = None
    # The file this config was read from; None for the empty default config.
    path: Path | None = None

    def baseline_path(self) -> Path | None:
        """``baseline`` resolved against the folder of the config file that names it. A config can
        be somebody else's file, so a network share or a device in it is a ``ConfigError`` before
        anything looks there: on Windows a look connects to the host."""
        if not self.baseline:
            return None
        if is_network_or_device(self.baseline):
            raise ConfigError(f"{self.path}: baseline is on a network share or a device, which a "
                              "config cannot name; copy it to a local path, or pass --baseline")
        baseline = Path(self.baseline).expanduser()
        if self.path is not None and not baseline.is_absolute():
            return Path(self.path).parent / baseline
        return baseline

    def sets_gate(self) -> bool:
        """True when the config sets a severity or score gate of its own."""
        return self.fail_on is not None or self.fail_on_score is not None

    def describe(self) -> str:
        """One line on what the config changes, for the log: a config committed to the scanned
        repository can relax the gate, and that must never happen silently."""
        parts = [
            f"{len(self.exclude)} exclude(s)",
            f"{len(self.ignore)} ignored rule(s)",
            f"{len(self.policy)} policy override(s)",
        ]
        if self.fail_on:
            parts.append(f"fail_on = {self.fail_on}")
        if self.fail_on_score is not None:
            parts.append(f"fail_on_score = {self.fail_on_score}")
        if self.fail_on_unanalyzed:
            parts.append("fail_on_unanalyzed = true")
        if self.baseline:
            parts.append(f"baseline = {self.baseline}")
        return f"{self.path} ({', '.join(parts)})"

    def ignored_rules(self) -> set[str]:
        """Rule ids suppressed entirely: the `ignore` list plus policy `ignore` entries."""
        return {*self.ignore, *(r for r, action in self.policy.items() if action == "ignore")}


def find_config(start: Path | None = None) -> Path | None:
    """Return the path to ``.skilltotal.toml`` in ``start`` (default: CWD), or None."""
    # Relative to the current directory when looked up there, so the report names it that way.
    candidate = (Path(start) if start else Path()) / CONFIG_NAME
    return candidate if candidate.is_file() else None


def load_config(path: Path) -> Config:
    """Parse a ``.skilltotal.toml`` file; raise ``ConfigError`` for anything it cannot honor."""
    # utf-8-sig strips a leading BOM if present (Windows editors / PowerShell often add one);
    # tomllib rejects a BOM, which would otherwise silently void the whole config (fail-open).
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(_MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc.strerror or exc}") from exc
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ConfigError(f"{path}: larger than {_MAX_CONFIG_BYTES // 1024} KB, too large for a "
                          "config")
    text = raw.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    data = _parse(text, path)
    unknown = sorted(k for k in data if k not in _KEYS)
    if unknown:
        raise ConfigError(f"{path}: unknown key(s) {', '.join(unknown)}; "
                          f"known keys: {', '.join(_KEYS)}")
    unanalyzed = data.get("fail_on_unanalyzed", False)
    if not isinstance(unanalyzed, bool):
        raise ConfigError(f"{path}: fail_on_unanalyzed must be true or false, not {unanalyzed!r}")
    config = Config(
        fail_on=_level_value(data, path),
        fail_on_score=_score_value(data, path),
        fail_on_unanalyzed=unanalyzed,
        exclude=_str_list_value(data, "exclude", path),
        ignore=_str_list_value(data, "ignore", path),
        baseline=_str_value(data, "baseline", path),
        min_age=_min_age_value(data, path),
        policy=_policy_value(data, path),
        path=Path(path),
    )
    _check_rule_ids(config, path)
    return config


def _user_config() -> Path | None:
    """``~/.skilltotal.toml``, or None without a home folder."""
    try:
        return Path.home() / CONFIG_NAME
    except RuntimeError:
        return None


def user_min_age(notes: list[str] | None = None) -> timedelta | None:
    """The shortest release age set in the user's own ``~/.skilltotal.toml``, None when none is.

    No other config is read for it. The file in the current folder belongs to the project, and one
    inside a component to its author: either could turn the limit off for the person it protects.
    None means that there is no file, or that nothing in it can be a limit. Anything that leaves
    this open is a ``ConfigError``: a file that cannot be opened, one that cannot be parsed and may
    hold a limit (``_may_hold_limit``), and a key that looks like a misspelled ``min_age``. What the
    file sets apart from that is not judged here, since guard and the hook use nothing else of it;
    for keys no config has, a line for the person is added to ``notes``.
    """
    path = _user_config()
    if path is None or not _exists(path):
        return None
    # os.path: Path.is_file raises for some of what it cannot look at.
    if not os.path.isfile(path):
        raise ConfigError(f"{path}: not a file that can be read (a folder or a broken link?)")
    raw = _user_bytes(path)
    # Read as load_config reads it: a comment in another encoding does not matter.
    text = raw.decode("utf-8-sig", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    try:
        if "\0" in text:
            raise ConfigError(f"{path}: not UTF-8 text; save it as UTF-8 (the > of Windows "
                              "PowerShell writes UTF-16)")
        if tomllib is None:
            _check_simple(text, path)
        data = _parse(text, path)
    except ConfigError:
        names = _written_keys(_utf16_text(raw) or text)
        if _may_hold_limit(raw, names):
            raise
        _note_unknown(names, path, notes)
        return None
    keys = list(_keys(data))
    if (isinstance(data.get("policy", {}), dict)
            and not any(_names_age(table, key) for table, key, _ in keys)):
        _note_unknown([f"{table}.{key}" if table else key for table, key, value in keys
                       if (table or key) not in _KEYS and not isinstance(value, dict)],
                      path, notes)
        return None
    limit = load_config(path).min_age
    if limit is None:
        raise ConfigError(f"{path}: to hold back new releases, write a line min_age = \"7d\" "
                          "under [policy]; no other key sets the limit")
    return limit or None


def _note_unknown(names: list[str], path: Path, notes: list[str] | None) -> None:
    if names and notes is not None:
        shown = ", ".join(" ".join(name.split())[:40] for name in names[:3])
        more = f" and {len(names) - 3} more" if len(names) > 3 else ""
        notes.append(f"{path}: unknown key(s) {shown}{more}, ignored here; a minimum release age "
                     "is min_age = \"7d\" under [policy]")


def _utf16_text(raw: bytes) -> str | None:
    """The text of a UTF-16 file, None when ``raw`` is not clearly one. Without a byte order mark
    only ASCII text counts, where every second byte is a NUL."""
    for encoding, mark in (("utf-16-le", b"\xff\xfe"), ("utf-16-be", b"\xfe\xff")):
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        if "\0" not in text and (raw.startswith(mark) or text.isascii()):
            return text.lstrip("\ufeff")
    return None


def _may_hold_limit(raw: bytes, names: list[str]) -> bool:
    """Whether a config that cannot be parsed could be meant to set a limit; ``names`` are the
    unknown keys seen in it. When in doubt it could: a person who set a limit must not lose it."""
    # Without the NULs, UTF-16 reads as ASCII, also where only a part of the file is UTF-16.
    seen = raw.replace(b"\0", b"").lower()
    return (b"age" in seen
            # An escape that can spell a letter of a key.
            or re.search(rb"\\[ux][0-9a-f]", seen) is not None
            # policy = "7d"
            or re.search(rb"policy[\"']?\s*=\s*[^\s{]", seen) is not None
            # NULs in a file that is not UTF-16.
            or (b"\0" in raw and _utf16_text(raw) is None)
            # A letter of another alphabet can look like one of min_age, or be invisible in it.
            or any(not name.isascii() or _names_age("", name) for name in names))


def _written_keys(text: str) -> list[str]:
    """The names before an = in a config that cannot be parsed, without those a config has."""
    names = (m[1].strip("\"'") for m in _WRITTEN_KEY.finditer(text)
             if m[2] and not m[1].startswith("#"))
    return [n for n in names if n and n not in _KEYS and not n.upper().startswith("ST-")]


def _exists(path: Path) -> bool:
    """Whether anything has this name, a broken link too. A folder that cannot be looked into, or a
    home on a server that does not answer, is an error: the file may be there."""
    try:
        os.lstat(path)
    except OSError as exc:
        # Windows reports an unreachable server as "not found" as well; 2 and 3 are a missing
        # file and a missing folder.
        if (isinstance(exc, (FileNotFoundError, NotADirectoryError))
                and getattr(exc, "winerror", None) in (None, 2, 3)):
            return False
        raise ConfigError(f"cannot read config {path}: {exc.strerror or exc}") from exc
    return True


def _user_bytes(path: Path) -> bytes:
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_CONFIG_BYTES + 1)
    except OSError as exc:
        raise ConfigError(f"cannot read config {path}: {exc.strerror or exc}") from exc
    if len(raw) > _MAX_CONFIG_BYTES:
        raise ConfigError(f"{path}: larger than {_MAX_CONFIG_BYTES // 1024} KB, too large for a "
                          "config")
    return raw


def _keys(data: dict[str, object]) -> Iterator[tuple[str, str, object]]:
    """Every key of a parsed config with the top-level key it is under ("" for one of its own) and
    its value."""
    todo: list[tuple[str, object]] = [("", data)]
    while todo:
        table, value = todo.pop()
        if isinstance(value, dict):
            for key, inner in value.items():
                yield table, key, inner
                todo.append((table or key, inner))
        elif isinstance(value, list):
            todo.extend((table, inner) for inner in value)


def _names_age(table: str, key: str) -> bool:
    """Whether a key could be meant as ``min_age``. ``[policy]`` holds rule ids and ``min_age``, so
    there it is any key that is no rule id; elsewhere, one that reads like a shortest age."""
    if key.upper().startswith("ST-"):
        return False
    if table == "policy":
        return True
    letters = re.sub("[^a-z]", "", key.lower())
    return key not in _KEYS and re.search("^(min|age)|min.*age|releaseage", letters) is not None


def _check_simple(text: str, path: Path) -> None:
    """Python 3.10 has no TOML parser, and the fallback passes over what it does not know: a quoted
    or dotted key, an inline table, a table other than [policy]. A limit could be in any of them,
    so a line that is not in the plain form the fallback reads is an error, and the caller looks at
    the raw text."""
    in_list = in_policy = False
    for line in text.split("\n"):
        bare = _TOML_TEXT.sub(lambda m: "" if m[0].startswith("#") else '"', line).strip()
        if in_list:
            in_list = "]" not in bare
            plain = re.fullmatch(r'[",\s]*\]?', bare)
        elif in_policy:
            # The fallback refuses any other line it cannot read, but ends the table here.
            plain = not bare.startswith("[")
        elif re.fullmatch(r"\s*\[\s*policy\s*\]\s*(?:#.*)?", line):
            in_policy = plain = True
        else:
            plain = not bare or re.fullmatch(r"(?!policy\b)[A-Za-z_][\w-]*\s*=\s*"
                                             r'(?:"|[\w.+-]+|\[[",\s]*\]?)', bare)
            in_list = "[" in bare and "]" not in bare
        if not plain:
            raise ConfigError(f"{path}: Python 3.10 cannot read the line {line.strip()[:80]!r}; "
                              "write one plain key = value on a line, min_age under [policy]")


def _min_age_value(data: dict[str, object], path: Path) -> timedelta | None:
    """Takes ``min_age`` out of ``[policy]``, whose other keys are rule ids."""
    policy = data.get("policy")
    if not isinstance(policy, dict) or "min_age" not in policy:
        return None
    data["policy"] = {k: v for k, v in policy.items() if k != "min_age"}
    user = _user_config()
    if user is None or not user.exists() or not Path(path).samefile(user):
        raise ConfigError(f"{path}: min_age works only in your own ~/{CONFIG_NAME}, where a "
                          "project or a component cannot change it")
    value = policy["min_age"]
    try:
        return parse_age(value if isinstance(value, str) else "")
    except ValueError as exc:
        raise ConfigError(f"{path}: [policy] min_age = {value!r}: {exc}") from exc


def _check_rule_ids(config: Config, path: Path) -> None:
    """A rule id no rule has is an error: `ignore = ["ST-SHEL-PY"]` or a `block` on a typo would
    silently do nothing, and the gate the person meant to set would be off."""
    # The scanners load only when a config names rules.
    from skilltotal.rules import get_rules, unknown_rule_hint

    if not (config.ignore or config.policy):
        return
    known = sorted(r.id for r in get_rules())
    known_set = set(known)
    for where, ids in (("ignore", config.ignore), ("[policy]", list(config.policy))):
        for rule_id in ids:
            if rule_id in known_set:
                continue
            hint = unknown_rule_hint(rule_id, known)
            raise ConfigError(f"{path}: {where}: unknown rule id {rule_id!r}; {hint}")


def _parse(text: str, path: Path) -> dict[str, object]:
    # No key of the config has a dot, so a line with many outside strings and comments is no config.
    if any(line.count(".") > _MAX_LINE_DOTS for line in _TOML_TEXT.sub("", text).split("\n")):
        raise ConfigError(f"{path}: a key nested too deeply")
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
        except (tomllib.TOMLDecodeError, ValueError) as exc:
            raise ConfigError(f"{path}: not valid TOML: {exc}") from exc
        # tomllib recurses: a value nested a few thousand levels deep exhausts the stack.
        except RecursionError as exc:
            raise ConfigError(f"{path}: not valid TOML: nested too deeply") from exc
        return data if isinstance(data, dict) else {}
    try:
        return _fallback_parse(text)
    except ConfigError as exc:
        raise ConfigError(f"{path}: {exc}") from exc


def _fallback_parse(text: str) -> dict[str, object]:
    """Parse of the supported keys on Python 3.10, which has no tomllib.

    As strict as tomllib where it matters: what it cannot read is an error, never a key dropped,
    because a dropped key is a gate switched off. Tested on every Python version.
    """
    out: dict[str, object] = {}
    # Top-level keys before any [table]: one the parser does not know is reported, not skipped.
    top = re.split(r"^\s*\[", text, maxsplit=1, flags=re.MULTILINE)[0]
    for m in re.finditer(r"^\s*([A-Za-z_][\w-]*)\s*=", top, re.MULTILINE):
        if m.group(1) not in _KEYS:
            out[m.group(1)] = None
    # A table other than [policy] is a key the config does not have.
    for m in re.finditer(r"^\s*\[\s*([^\]]*?)\s*\]\s*(?:#.*)?$", text, re.MULTILINE):
        if m.group(1) != "policy":
            out[m.group(1)] = None
    for key in ("fail_on", "baseline"):
        m = re.search(rf'^\s*{key}\s*=\s*(.*?)\s*(?:#.*)?$', text, re.MULTILINE)
        if m:
            raw = m.group(1)
            if raw.startswith('"') and not (len(raw) >= 2 and raw.endswith('"')):
                raise ConfigError(f"not valid TOML: unterminated string in {key}")
            out[key] = raw[1:-1] if len(raw) >= 2 and raw[0] == raw[-1] == '"' else raw
    m = re.search(r"^\s*fail_on_score\s*=\s*(.*?)\s*(?:#.*)?$", text, re.MULTILINE)
    if m:
        out["fail_on_score"] = int(m.group(1)) if m.group(1).isdigit() else m.group(1)
    m = re.search(r"^\s*fail_on_unanalyzed\s*=\s*([^#\n]*?)\s*(?:#.*)?$", text, re.MULTILINE)
    if m:
        value = m.group(1)
        out["fail_on_unanalyzed"] = {"true": True, "false": False}.get(value, value)
    for key in ("exclude", "ignore"):
        m = re.search(rf"^\s*{key}\s*=\s*\[([^\]]*)\]", text, re.MULTILINE)
        if m:
            out[key] = [v.strip().strip("\"'") for v in m.group(1).split(",") if v.strip()]
        else:
            # Not a list (`exclude = "vendor/*"`): kept as written, so the check rejects it.
            m = re.search(rf"^\s*{key}\s*=\s*(.*?)\s*(?:#.*)?$", text, re.MULTILINE)
            if m:
                out[key] = m.group(1)
    m = re.search(r"^\s*\[\s*policy\s*\]\s*(?:#[^\n]*)?$(.*?)(?=^\s*\[|\Z)", text,
                  re.MULTILINE | re.DOTALL)
    if m:
        policy: dict[str, object] = {}
        for line in m.group(1).splitlines():
            if not line.strip() or line.strip().startswith("#"):
                continue
            kv = re.match(r"""\s*["']?([\w.-]+)["']?\s*=\s*["']([^"']*)["']\s*(?:#.*)?$""", line)
            if not kv:
                raise ConfigError(f"not valid TOML in [policy]: {line.strip()!r}")
            policy[kv.group(1)] = kv.group(2)
        out["policy"] = policy
    return out


def _level_value(data: dict[str, object], path: Path) -> str | None:
    if "fail_on" not in data:
        return None
    value = data["fail_on"]
    if isinstance(value, str) and value.lower() in _LEVELS:
        return value.lower()
    raise ConfigError(f"{path}: fail_on must be one of low, medium, high, critical, "
                      f"not {value!r}")


def _score_value(data: dict[str, object], path: Path) -> int | None:
    if "fail_on_score" not in data:
        return None
    value = data["fail_on_score"]
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 100:
        return value
    raise ConfigError(f"{path}: fail_on_score must be a whole number from 0 to 100, "
                      f"not {value!r}")


def _str_value(data: dict[str, object], key: str, path: Path) -> str | None:
    if key not in data:
        return None
    value = data[key]
    if isinstance(value, str) and value:
        return value
    raise ConfigError(f"{path}: {key} must be a non-empty string, not {value!r}")


def _str_list_value(data: dict[str, object], key: str, path: Path) -> list[str]:
    if key not in data:
        return []
    value = data[key]
    if isinstance(value, list) and all(isinstance(v, str) and v for v in value):
        return list(value)
    raise ConfigError(f"{path}: {key} must be a list of non-empty strings, not {value!r}")


def _policy_value(data: dict[str, object], path: Path) -> dict[str, str]:
    """``rule id -> block | warn | ignore``; anything else is an error, not a dropped entry: a
    misspelled `block` would leave the rule unblocked."""
    if "policy" not in data:
        return {}
    value = data["policy"]
    if not isinstance(value, dict):
        raise ConfigError(f"{path}: [policy] must be a table of rule id = action")
    out: dict[str, str] = {}
    for rule_id, action in value.items():
        normalized = action.lower() if isinstance(action, str) else None
        if not (isinstance(rule_id, str) and rule_id) or normalized not in _POLICY_ACTIONS:
            raise ConfigError(f"{path}: [policy] {rule_id!r} = {action!r}: the action must be "
                              f"block, warn or ignore")
        out[rule_id] = normalized
    return out
