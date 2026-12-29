"""File indexing and evidence extraction.

The :class:`FileIndex` walks a component directory once, caches the text of each analyzable
file, and provides precise *offset -> line* mapping so scanners can produce exact
:class:`~skilltotal.models.Evidence` (file, line_start, line_end, snippet) for every regex
match. Centralizing traversal here means every scanner inherits identical, safe filtering
(skipping VCS dirs, dependency trees, and binaries).
"""

from __future__ import annotations

import ast
import bisect
import codecs
import fnmatch
import io
import os
import re
import stat
import tokenize
from collections.abc import Callable, Collection, Container, Iterable, Iterator, Sequence
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path

from skilltotal import bounded_json, jsonc
from skilltotal.concat_normalize import fold_string_concats
from skilltotal.file_parts import (
    MAX_CANDIDATES,
    MAX_CUT_FILES,
    MAX_PART_BYTES,
    MAX_STATE_BYTES,
    MAX_STREAMED_BYTES,
    Cut,
    part_size,
    read_parts,
    without_padding,
)
from skilltotal.js_declarations import one_per_name
from skilltotal.js_flow import Pool
from skilltotal.models import Evidence
from skilltotal.node_interop import call_sites, fold
from skilltotal.read_limits import (
    DATA_SUFFIXES,
    DEFAULT_LIMITS,
    PARTS_SUFFIXES,
    ReadLimits,
)
from skilltotal.regex_lead import quick
from skilltotal.text_normalize import (
    HAS_IGNORABLE,
    JS_ASCII_ESCAPE,
    gap_kinds,
    js_unescaped,
    loose_fold,
    normalize_with_map,
)


def _matches_any(relpath: str, patterns: tuple[str, ...]) -> bool:
    """True if a posix relpath matches any glob (matched against the full path and basename)."""
    name = relpath.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(relpath, p) or fnmatch.fnmatch(name, p) for p in patterns)

# Directories that never contain the component's own first-party source.
SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        # Vendored third-party dependency trees (Go modules, PHP Composer, some JS): the
        # component's OWN authored behavior is what we analyze, not the code of its bundled
        # dependencies — exactly the reason node_modules is skipped. Without this, a project
        # that vendors the Go cloud SDKs (e.g. wandb: core/vendor/cloud.google.com, Azure) was
        # scored on the SDKs' credential-path / header-name-constant code, not its own.
        "vendor",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".idea",
        # `.vscode` is NOT skipped: a `tasks.json` with `runOn: folderOpen` runs a command when the
        # folder is opened, and the Miasma npm worm (2026) shipped its re-infection script there.
        "site-packages",
        # Generated coverage reports: coverage.py / nyc render the project's OWN source as HTML
        # (double-counting every finding already scanned in the real source) plus scaffolding —
        # a build artifact, never first-party code (gcsfs ships coverage_html_report/).
        "htmlcov",
        "coverage_html_report",
    }
)


# Names the walk passes over whatever they are (a file or a link named so, too), as it always
# has: version control, caches and generated reports, and dependency trees. `env`, `venv`, `.venv`
# and `site-packages` are not here: those are judged by what they hold (see skipped_dir_kind).
_ALWAYS_SKIPPED_NAMES: frozenset[str] = frozenset(
    {
        ".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".tox", ".mypy_cache",
        ".pytest_cache", ".idea", "htmlcov", "coverage_html_report",
    }
)


# Build-output directories, skipped for a REPOSITORY and scanned for a PUBLISHED PACKAGE.
#
# In a repo these hold emitted copies of first-party source that is also checked in, so scanning
# them double-counts every finding. A published npm tarball is the mirror image: `.npmignore` /
# `files` keep the sources out and ship only the build output, so skipping it scanned nothing but
# the manifest and the README. That was a silent false negative — the worst failure mode for a
# scanner — measured across the public MCP registry at 11 of 12 sampled npm packages that reported
# zero findings while in fact shipping shell execution, network egress or filesystem access.
BUILD_OUTPUT_DIRS: frozenset[str] = frozenset({"dist", "build"})


# A minified/bundled script: code suffixes only, and only when the file is both large and written
# with almost no line breaks.
_MINIFIABLE_SUFFIXES: frozenset[str] = frozenset({".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx"})
_MINIFIED_MIN_BYTES = 20_000
_MINIFIED_AVG_LINE = 500


def _is_minified(filename: str, text: str) -> bool:
    """True for a bundled/minified script, which must not be scanned as first-party source.

    Two reasons, and the first is the important one. Every confirmed finding must carry evidence
    the reader can check — file, line and snippet. A bundle is one 400 KB line, so its "snippet"
    is unverifiable noise and its "line 1" is meaningless; reporting findings from it would break
    the guarantee the product is built on. Second, a bundle inlines its dependencies, so matches
    there describe libraries rather than the component's own authored behavior — the reason
    ``node_modules`` is skipped.

    Such files are surfaced as ``needs_review`` instead of silently vanishing: "this component
    ships a bundle we did not analyze" is itself a fact worth stating, and needs_review never
    affects the score.

    The test is deliberately narrow — a code suffix, a substantial size, and almost no newlines —
    so ordinary long-line files (a one-line JSON fixture, a big minified stylesheet) are untouched.
    """
    if not filename.lower().endswith(tuple(_MINIFIABLE_SUFFIXES)):
        return False
    if len(text) < _MINIFIED_MIN_BYTES:
        return False
    return len(text) / max(1, text.count("\n") + 1) > _MINIFIED_AVG_LINE


_IDENTIFIER = re.compile(r"[A-Za-z_$][\w$]{0,200}")
_MAP_PATH = re.compile(r"[A-Za-z0-9._/@+:~-]{0,300}")
_VLQ = re.compile(r"[A-Za-z0-9+/,;=]*")
# The keys of the source map format (version 3, plus the ignore-list and debug-id extensions).
_SOURCE_MAP_KEYS = frozenset({
    "version", "file", "sourceRoot", "sources", "names", "mappings", "sourcesContent",
    "ignoreList", "x_google_ignoreList", "debugId", "debug_id",
})


def _is_codeless_source_map(filename: str, text: str) -> bool:
    """True for a JavaScript source map that carries no code: nothing in it to analyze.

    A source map cannot run (as JavaScript it is a syntax error, and only a debugger reads it).
    One with only the format's own keys, no ``sourcesContent``, paths in ``sources``, identifiers
    in ``names`` and a VLQ ``mappings`` string holds positions and names alone (TypeScript writes
    them so), and a TypeScript SDK ships one per module: skipping them saves a quarter of such a
    scan. Anything else in a ``.map`` is read like any file: source text, an extra key or an odd
    string can hold code the package loads itself, and for a minified bundle the map is the
    readable copy.
    """
    if not filename.lower().endswith(".map"):
        return False
    try:
        data, cut = bounded_json.loads_cut(text)
    except ValueError:  # not JSON: read it as a file
        return False
    if cut:  # nested past what any source map needs: read it as a file
        return False
    if not (isinstance(data, dict) and set(data) <= _SOURCE_MAP_KEYS):
        return False
    if any(data.get("sourcesContent") or []):
        return False
    sources, names = data.get("sources"), data.get("names") or []
    paths = [*(sources if isinstance(sources, list) else [None]),
             data.get("file") or "", data.get("sourceRoot") or ""]
    ignored = [*(data.get("ignoreList") or []), *(data.get("x_google_ignoreList") or [])]
    debug_id = str(data.get("debugId") or data.get("debug_id") or "")
    return (
        isinstance(data.get("mappings"), str) and bool(_VLQ.fullmatch(data["mappings"]))
        and all(isinstance(p, str) and _MAP_PATH.fullmatch(p) for p in paths)
        and isinstance(names, list)
        and all(isinstance(n, str) and _IDENTIFIER.fullmatch(n) for n in names)
        and all(isinstance(i, int) for i in ignored)
        and bool(re.fullmatch(r"[0-9A-Fa-f-]{0,64}", debug_id))
    )


# SkillTotal's own outputs (`scan --sarif/--json --output`, `--write-baseline`). A report quotes the
# detection patterns in its rule descriptions and the findings it reported, so read as component
# content it made the next scan of the same folder report MALICIOUS. Recognised by content, never
# by name: the whole file must parse as pure JSON (which runs nothing) with exactly the shape
# SkillTotal writes. Strings that must appear near either end of each shape, checked before parsing.
_OWN_OUTPUT_HINTS = ('"SkillTotal"', '"skilltotal_version"', '"suppressed"')
_OWN_OUTPUT_PEEK = 4096
_SARIF_KEYS = frozenset({"$schema", "version", "runs"})
_SARIF_RUN_KEYS = frozenset(
    {"automationDetails", "tool", "taxonomies", "results", "properties"})
_REPORT_KEYS = frozenset({
    "component", "risk_score", "risk_level", "summary", "verdict", "capabilities", "traits",
    "findings", "needs_review", "metadata",
})
_BASELINE_FINGERPRINT = re.compile(r"[0-9a-f]{16}")


def is_skilltotal_output(text: str) -> bool:
    """True if ``text`` is, in full, a SARIF log whose every run's tool is SkillTotal, a SkillTotal
    JSON report (its exact top-level keys, with SkillTotal's version metadata), or a baseline
    written by ``--write-baseline`` (``version`` and a list of fingerprints, nothing else)."""
    if not text.lstrip().startswith("{"):
        return False
    ends = text[:_OWN_OUTPUT_PEEK] + text[-_OWN_OUTPUT_PEEK:]
    if not any(hint in ends for hint in _OWN_OUTPUT_HINTS):
        return False
    try:
        data, cut = bounded_json.loads_cut(text)
    except ValueError:
        return False
    if cut or not isinstance(data, dict):
        return False
    keys = set(data)
    if keys == {"version", "suppressed"}:
        items = data["suppressed"]
        return (
            isinstance(data["version"], int) and isinstance(items, list)
            and all(isinstance(i, str) and _BASELINE_FINGERPRINT.fullmatch(i) for i in items)
        )
    if keys <= _SARIF_KEYS and "runs" in keys:
        runs = data["runs"]
        return (
            data.get("version") == "2.1.0" and isinstance(runs, list) and bool(runs)
            and all(_is_skilltotal_run(run) for run in runs)
        )
    if keys == _REPORT_KEYS:
        meta = data["metadata"]
        return (
            isinstance(meta, dict)
            and isinstance(meta.get("skilltotal_version"), str)
            and isinstance(meta.get("schema_version"), str)
            and isinstance(meta.get("ruleset_version"), int)
        )
    return False


def _is_skilltotal_run(run: object) -> bool:
    if not (isinstance(run, dict) and set(run) <= _SARIF_RUN_KEYS):
        return False
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, dict) else None
    return isinstance(driver, dict) and driver.get("name") == "SkillTotal"


def is_build_output_path(relpath: str) -> bool:
    """True when the path sits under a build-output directory (``dist/``, ``build/``)."""
    return any(part in BUILD_OUTPUT_DIRS for part in relpath.replace("\\", "/").split("/"))


# Why the walk passed over a directory (see skipped_dir_kind). VCS, caches and generated reports
# hold nothing a component runs; the other kinds hold code someone else wrote or a copy of the
# component's own, and a report says it did not read them.
SKIP_VCS = "vcs"
SKIP_GENERATED = "generated"
SKIP_DEPENDENCIES = "dependencies"
SKIP_VENDORED = "vendored"
SKIP_VIRTUALENV = "virtualenv"
SKIP_BUILD_OUTPUT = "build_output"
_VCS_DIRS = frozenset({".git", ".hg", ".svn"})
_GENERATED_DIRS = frozenset(
    {"__pycache__", ".mypy_cache", ".pytest_cache", ".idea", "htmlcov", "coverage_html_report"}
)
# `env`, `venv` and `.venv` are the conventional names of a Python virtual environment, and a
# real one is third-party code. Skipped by name alone, they also hid a component's own
# `lib/env/loader.js` (and `pkg/venv/x.py`): a payload filed there was never read. So a directory
# is a virtual environment when it looks like one, whatever it is called.
_VENV_NAMES = frozenset({"env", "venv", ".venv"})
_INSTALL_LAYOUT = re.compile(r"^python\d+(?:\.\d+)?t?$")


def _is_virtualenv(path: Path, name: str) -> bool:
    """True for a Python virtual environment (venv, virtualenv, conda) at ``path``.

    ``pyvenv.cfg`` (venv and virtualenv 20+) or ``conda-meta/`` mark one under any name; the
    conventional names also count with an activation script or a ``site-packages`` tree (older
    virtualenv). Existence checks only: nothing is read.
    """
    if "env" not in name.lower():
        return False
    try:
        if (path / "pyvenv.cfg").is_file() or (path / "conda-meta").is_dir():
            return True
        if name not in _VENV_NAMES:
            return False
        if any(path.joinpath(*rel).is_file() for rel in (
            ("bin", "activate"), ("Scripts", "activate"), ("Scripts", "activate.bat"),
        )):
            return True
        if (path / "Lib" / "site-packages").is_dir():
            return True
        lib = path / "lib"
        return lib.is_dir() and any(
            _INSTALL_LAYOUT.match(p.name) and (p / "site-packages").is_dir()
            for p in lib.iterdir()
        )
    except OSError:
        return False


def _in_install_layout(path: Path) -> bool:
    """True for a ``site-packages`` directory where an interpreter installs packages:
    ``lib/python3.12/site-packages`` or Windows' ``Lib/site-packages``."""
    parent = path.parent
    return parent.name == "Lib" or (
        bool(_INSTALL_LAYOUT.match(parent.name)) and parent.parent.name in ("lib", "lib64")
    )


def skipped_dir_kind(path: Path, name: str, *, skip_build_output: bool = True) -> str | None:
    """Why the walk does not enter the directory ``path`` (named ``name``), or None to enter it.

    Version control, caches and generated reports are never component content. ``node_modules``
    and vendored trees (``vendor/``, and ``vendored-*`` by convention: numpy ships
    ``vendored-meson/``) are dependencies: the component's own behavior is what is analyzed, and a
    Go project's vendored cloud SDKs once scored it on their credential-path code (wandb).
    A virtual environment counts only when it is one, and
    ``site-packages`` only where an interpreter installs into it; anywhere else those names are
    ordinary folders. Build output is skipped for a repository and read for a published package.
    Code a component loads from a skipped folder by a path it spells out is read anyway (see
    ``skilltotal.loaded_code``).
    """
    if name in _VCS_DIRS:
        return SKIP_VCS
    if name in _GENERATED_DIRS:
        return SKIP_GENERATED
    if name == "node_modules":
        return SKIP_DEPENDENCIES
    if name == "vendor" or name.startswith("vendored-"):
        return SKIP_VENDORED
    if name == ".tox":
        return SKIP_VIRTUALENV
    if name == "site-packages":
        return SKIP_DEPENDENCIES if _in_install_layout(path) else None
    if _is_virtualenv(path, name):
        return SKIP_VIRTUALENV
    if skip_build_output and name in BUILD_OUTPUT_DIRS:
        return SKIP_BUILD_OUTPUT
    return None


# A Windows reparse tag with this bit stands for another path: a symbolic link, a junction, a
# mount point. Other reparse points (cloud-file placeholders, deduplicated files) are the file
# itself, so a component in a synced folder is still read.
_REPARSE_NAME_SURROGATE = 0x20000000


def _stat_is_link(st: os.stat_result) -> bool:
    """True for an ``lstat`` result that is a link rather than a file or directory of its own.

    On Windows a junction is not a symbolic link (``S_ISLNK`` is false and Python < 3.12 has no
    ``is_junction``); it shows as a reparse point whose tag stands for another path.
    """
    if stat.S_ISLNK(st.st_mode):
        return True
    attributes = getattr(st, "st_file_attributes", 0)
    return bool(attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT) and bool(
        getattr(st, "st_reparse_tag", 0) & _REPARSE_NAME_SURROGATE
    )


def is_link(path: Path) -> bool:
    """True when ``path`` itself is a symbolic link or a Windows junction (it is not followed)."""
    try:
        return _stat_is_link(os.lstat(path))
    except (OSError, ValueError):
        return False


def is_regular_file(path: Path) -> bool:
    """True when ``path`` is a regular file in its own right, not a link to one.

    Manifest checks use this instead of ``exists()``: a ``package.json`` that is a link can point
    at any file on the machine that runs the scan, and a directory of that name is no manifest.
    """
    try:
        st = os.lstat(path)
    except (OSError, ValueError):
        return False
    return stat.S_ISREG(st.st_mode) and not _stat_is_link(st)


def _entry_is_link(entry: os.DirEntry) -> bool:
    if entry.is_symlink():
        return True
    # A junction is visible only through its reparse data, which Windows hands over with the
    # directory listing; elsewhere `is_symlink` is the whole answer and costs no extra call.
    return os.name == "nt" and _stat_is_link(entry.stat(follow_symlinks=False))


def _is_plain_file(entry: os.DirEntry) -> bool:
    """A regular file, other than the ``.git`` file of a submodule or a linked work tree."""
    try:
        return entry.name != ".git" and not _entry_is_link(entry) and entry.is_file(
            follow_symlinks=False)
    except OSError:
        return False


def walk_files(
    root: Path,
    *,
    skip: Callable[[str], bool] | None = None,
    skip_dir: Callable[[tuple[str, ...], Path], bool] | None = None,
    on_skip: Callable[[tuple[str, ...], os.DirEntry], None] | None = None,
    links: list[str] | None = None,
    unreadable: list[str] | None = None,
) -> Iterator[Path]:
    """Every regular file under ``root``, never reached through a link.

    A symbolic link or a Windows junction can point anywhere on the machine that runs the scan --
    the home directory of whoever runs it -- so neither is entered nor read: its relative path
    goes to ``links`` instead. A directory or link whose name ``skip`` rejects is passed over
    without being entered (a file is not: ``vendored-setup.sh`` is no vendored tree), so a skipped
    ``node_modules`` (where package managers plant links) is
    never walked at all. ``skip_dir`` judges a real directory by its relative path and location
    (a virtual environment is one by its contents, not its name). Each entry passed over is
    reported to ``on_skip``. A directory that cannot be listed goes to ``unreadable`` with a
    trailing ``/``. FIFOs, sockets and devices are not yielded: they hold no content, and opening
    a FIFO blocks. The walk keeps its own stack, so a deep tree cannot exhaust the recursion
    limit.
    """
    pending: list[tuple[str, ...]] = [()]
    while pending:
        parts = pending.pop()
        try:
            with os.scandir(root.joinpath(*parts)) as listing:
                entries = list(listing)
        except OSError:
            if unreadable is not None:
                unreadable.append("/".join(parts) + "/" if parts else "./")
            continue
        for entry in entries:
            rel = (*parts, entry.name)
            if skip is not None and skip(entry.name) and not _is_plain_file(entry):
                if on_skip is not None:
                    on_skip(rel, entry)
                continue
            try:
                if _entry_is_link(entry):
                    if links is not None:
                        links.append("/".join(rel))
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = not is_dir and entry.is_file(follow_symlinks=False)
            except OSError:
                if unreadable is not None:
                    unreadable.append("/".join(rel))
                continue
            if is_dir:
                if skip_dir is not None and skip_dir(rel, Path(entry.path)):
                    if on_skip is not None:
                        on_skip(rel, entry)
                    continue
                pending.append(rel)
            elif is_file:
                yield Path(entry.path)


def component_files(root: Path, *, skip_build_output: bool = True) -> Iterator[Path]:
    """The files the index walk visits under ``root``, for a scanner that walks on its own (an
    archive is not text, so it is not in the index): the same folders are passed over."""
    return walk_files(
        root,
        skip=lambda name: name in _ALWAYS_SKIPPED_NAMES or name.startswith("vendored-"),
        skip_dir=lambda rel, path: skipped_dir_kind(
            path, rel[-1], skip_build_output=skip_build_output
        ) is not None,
    )


# Directory segments and filename patterns that indicate non-shipped test code.
_TEST_DIR_SEGMENTS: frozenset[str] = frozenset(
    {"test", "tests", "__tests__", "__mocks__", "spec", "specs", "e2e", "selftest", "selftests"}
)
# A compound segment that still names a test tree, in either order: cli-e2e-tests,
# integration-tests, unit_test, api-spec (suffix form) and test-site, test_data, spec-helpers
# (prefix form). Only the suffix form existed at first, so a directory a project builds *for* its
# tests read as production code — firecrawl's `apps/test-site/` ships a deliberate
# prompt-injection sample to exercise its own scraper, and that fixture scored as a malicious
# indicator against the project.
# The `[-_]` boundary on both sides is what keeps ordinary words out: "latest", "contest",
# "protest", "testimonials" and "attestation" all still fail to match.
_TEST_SEGMENT_RE = re.compile(r"(?:.*[-_.])?(?:tests?|specs?|e2e)|(?:tests?|specs?|e2e)[-_].*")
# `^tests?\.\w+$`: a file literally named test.py / tests.py / test.ts is test scaffolding by
# convention even outside a tests/ dir (ragflow's sdk/python/test.py carried a doc-example API
# key that fed ST-COMBO-EXFIL). `^test(ing)?_?utils?\.`: a `testing_utils.py` / `test_utils.py`
# module is the project's test-support helpers (transformers' src/transformers/testing_utils.py
# ships a hardcoded CI `hf_` token). The anchors keep ordinary names (contest.py, testimonials.py,
# attest.js) out.
_TEST_FILE_RE = re.compile(
    r"\.test\.|\.spec\.|\.e2e(?:-spec)?\.|^tests?[-_]|[-_]tests?\.|^conftest\.py$|^tests?\.\w+$"
    r"|^test(?:ing)?_?utils?\."
)
# `[-_]tests?\.`: the suffix form with either separator (`parser_test.go`, `smoke-test.ts`,
# `mcp-route-test.ts`, `unit_tests.py`). An MCP server's `src/smoke-test.ts` compared a header with
# the literal "test-key" and spawned its own build, and read as a server that runs host commands
# behind a hard-coded token. The separator keeps `latest.js` and `contest.ts` out.
# `\.e2e(-spec)?\.`: the end-to-end test suffix (`docker.e2e.ts`, NestJS `app.e2e-spec.ts`). An MCP
# server's `src/docker.e2e.ts` ran `execFile('docker', ...)` to probe its own image and read as the
# server's shell capability. A file the manifest declares as an entry point is still read.
# `^tests?[-_]` covers the prefix form with either separator (`test-snapshot-budget.sh`,
# `test_render.py`): a hyphenated test script at the repo root carried a literal "IGNORE
# PREVIOUS INSTRUCTIONS" fixture and scored as a live directive. The `[-_]` boundary keeps
# `testimonials.md` and `testament.txt` out, as it does for directory names.
# A self-test named as such: `tools.selftest.mjs`, `selftest.py`, `self-test-all.js`. The boundary
# keeps a word that merely ends in the letters out (`myselftest.js`).
_SELF_TEST_FILE_RE = re.compile(r"(?:^|[._-])self[-_]?tests?\.|^self[-_]?tests?[-_]")
# The script that writes a project's test fixtures: `make_fixtures.py`, `gen-fixtures.mjs`,
# `generate_test_fixtures.py`. A model scanner's `tools/make_fixtures.py` built the hostile pickle
# its own gate must catch and read as a pickle gadget of the project. Only the verb-first name of
# a generator: `fixtures.py` alone is as often a loader that ships.
_FIXTURE_MAKER_FILE_RE = re.compile(
    r"^(?:make|gen|generate|build|create|write)[-_](?:test[-_])?fixtures?\."
)


def is_test_path(relpath: str) -> bool:
    """True if ``relpath`` looks like test code (not executed by consumers)."""
    parts = relpath.lower().split("/")
    for part in parts[:-1]:
        if part in _TEST_DIR_SEGMENTS or _TEST_SEGMENT_RE.fullmatch(part):
            return True
    name = parts[-1]
    return bool(
        _TEST_FILE_RE.search(name) or _SELF_TEST_FILE_RE.search(name)
        or _FIXTURE_MAKER_FILE_RE.search(name)
    )


# Data / evaluation / benchmark corpora: reference data, not the component's executed behavior
# or its agent-instruction surface. A prompt-injection string in eval_datasets/poisoning.yaml is
# a *test vector for a detector*, not behavior — analogous to test code, so its evidence is
# demoted to NeedsReview. Restricted to non-code data files so a real payload dropped as code in
# such a directory is still scanned and scored (see ``is_data_corpus_path``).
_DATA_CORPUS_SEGMENTS: frozenset[str] = frozenset(
    {
        "fixtures", "fixture", "testdata", "test-data", "test_data",
        "eval", "evals", "eval_datasets", "eval-datasets", "evaluation", "evaluations",
        "benchmark", "benchmarks", "datasets", "dataset",
        "golden", "goldens", "snapshots", "__snapshots__", "corpus", "corpora",
        # Security-testing payload lists (`payloads/llm_testing/adversarial_prompts.txt`,
        # `payloads/csp_bypass/waf_specific_bypasses.txt`): attack strings kept as data.
        "payloads",
        # Recorded research runs (`experiments/results/*.json`): an ASCII-smuggling study stores
        # the model outputs it measured, hidden tag characters included, and those scored as a
        # malicious indicator against the study itself. The experiment CODE is still scanned.
        "experiments", "experiment",
    }
)
# Executable code suffixes. Evidence in these is NEVER treated as inert corpus data, even inside
# a corpus directory — a real payload must not hide under fixtures/ or eval_datasets/.
_CODE_SUFFIXES: frozenset[str] = frozenset(
    {
        ".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".sh", ".bash", ".zsh",
        ".rb", ".go", ".rs", ".java", ".php", ".pl", ".lua", ".ps1", ".bat", ".cmd",
        ".c", ".cpp", ".cc", ".h", ".hpp",
    }
)


# Record-per-line and tabular formats are data wherever they live: nothing executes them and no
# agent reads them as instructions. An `issues.jsonl` export at a repo root carried the text of a
# prompt-injection *ticket* and scored as a live directive.
_DATA_SUFFIXES: frozenset[str] = frozenset(
    {".jsonl", ".ndjson", ".csv", ".tsv",
     # Detection signatures describe attacks by nature and are never executed by the component.
     ".yar", ".yara"}
)


def is_data_corpus_path(relpath: str) -> bool:
    """True if ``relpath`` is an inert data/eval/benchmark corpus file (not executed code).

    Requires BOTH a corpus directory segment AND a non-code file suffix, so reference data
    (``.yaml``/``.json``/``.jsonl``/``.csv``/``.md`` …) is demoted while any executable code in
    the same tree is still scanned and scored. Record/tabular suffixes (``_DATA_SUFFIXES``) are
    data regardless of directory.
    """
    parts = relpath.lower().split("/")
    name = parts[-1]
    dot = name.rfind(".")
    suffix = name[dot:] if dot > 0 else ""
    if suffix in _DATA_SUFFIXES:
        return True
    if not any(part in _DATA_CORPUS_SEGMENTS for part in parts[:-1]):
        return False
    return suffix not in _CODE_SUFFIXES


# Example / demo / benchmark scaffolding: code that ships with a component to *illustrate* or
# *measure* it, not its primary executed behavior. Unlike data corpora (non-code only), this
# demotes CODE too — an `examples/slack_example.py` binding 0.0.0.0, a `benchmark/test-project/`
# with a demo API key, a `.env.example` template — so a component isn't scored on its scaffolding.
# Like test code, the evidence is routed to needs_review (surfaced, not silenced), so a real
# payload hidden under examples/ is still reported for a human to review, just not auto-scored.
_EXAMPLE_DIR_SEGMENTS: frozenset[str] = frozenset(
    {"example", "examples", "demo", "demos", "sample", "samples", "benchmark", "benchmarks"}
)
# .env template files (never a live secret store — they document which vars to set).
_ENV_TEMPLATE_SUFFIXES: tuple[str, ...] = (
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.local.example",
)


def is_example_path(relpath: str) -> bool:
    """True if ``relpath`` is example/demo/benchmark scaffolding (incl. code) or a .env template."""
    parts = relpath.lower().split("/")
    if any(part in _EXAMPLE_DIR_SEGMENTS for part in parts[:-1]):
        return True
    name = parts[-1]
    return name.endswith(_ENV_TEMPLATE_SUFFIXES) or name == ".env.example"


# CI/CD pipeline configuration: executes on the PROJECT'S build service (CircleCI, GitHub
# Actions, GitLab CI, …), never on the machine of whoever installs or runs the component. A CI
# job that writes its own ~/.ssh/config to push docs (numpy's .circleci/config.yml) is the
# project operating its own infrastructure, not component behavior — so, like test code, its
# evidence is demoted to needs_review (surfaced, not scored). Install-time hooks (setup.py,
# npm postinstall) are NOT CI config and stay fully scored.
_CI_DIR_SEGMENTS: frozenset[str] = frozenset(
    {".circleci", ".buildkite", ".woodpecker", "cloudbuild"}
)
_CI_EXACT_NAMES: frozenset[str] = frozenset(
    {
        ".gitlab-ci.yml", ".travis.yml", "appveyor.yml", ".appveyor.yml",
        "azure-pipelines.yml", ".cirrus.yml", ".drone.yml", "jenkinsfile",
    }
)


def is_ci_path(relpath: str) -> bool:
    """True if ``relpath`` is CI/CD pipeline configuration (runs on the project's CI, not for
    the component's consumers)."""
    parts = relpath.lower().split("/")
    if any(part in _CI_DIR_SEGMENTS for part in parts[:-1]):
        return True
    # .github/workflows/* — the pair, not bare "workflows" (too generic a segment on its own).
    for i in range(len(parts) - 2):
        if parts[i] == ".github" and parts[i + 1] == "workflows":
            return True
    # An action's metadata under .github/ (`./.github/actions/x/action.yml`) is the project's own
    # CI helper as a rule; its run: steps are still read, and shown as needs_review.
    if parts[-1] in ("action.yml", "action.yaml") and ".github" in parts[:-1]:
        return True
    return parts[-1] in _CI_EXACT_NAMES


# Human-facing documentation / metadata: prose and ignore-files that are never executed and
# are not an agent-instruction surface. A pattern that appears only here is descriptive (a
# README showing an example attack, a CHANGELOG entry, a `.gitignore` listing `.env`), not the
# behavior itself, so its evidence is demoted to NeedsReview and never drives the score/verdict.
_DOC_DIR_SEGMENTS: frozenset[str] = frozenset({"docs", "doc"})
# Doc keywords matched as whole words (split on _ / -) in a prose-suffixed filename's stem,
# so README.md / CHANGELOG.rst / RULES_CHANGELOG.md count, but license.py / security.py (code)
# do not.
_DOC_KEYWORDS: frozenset[str] = frozenset(
    {
        "readme", "changelog", "changes", "history", "contributing", "security",
        "license", "licence", "notice", "authors", "maintainers",
    }
)
# Release and legal records: never an instruction surface, even when the name says what they are a
# record of (`RULES_CHANGELOG`, `PROMPT_HISTORY`). A subset of _DOC_KEYWORDS.
_RECORD_KEYWORDS: frozenset[str] = frozenset(
    {"changelog", "changes", "history", "license", "licence", "notice", "authors", "maintainers"}
)
_PROSE_SUFFIXES: frozenset[str] = frozenset({".md", ".mdx", ".rst", ".txt", ".adoc", ""})
# The subset that is documentation by default (see is_doc_path); `.txt` deliberately not included.
# (Distinct from `_MARKDOWN_SUFFIXES` further down, which serves a different purpose.)
_DOC_BY_DEFAULT_SUFFIXES: frozenset[str] = frozenset({".md", ".mdx", ".rst", ".adoc"})
# Name fragments that mark a markdown file as something an agent is meant to READ rather than a
# human: such files keep full scrutiny. Matched as substrings of the `[._-]`-split stem.
_INSTRUCTION_KEYWORDS: frozenset[str] = frozenset(
    {"prompt", "instruction", "rule", "agent", "skill", "system", "persona", "guideline",
     "policy", "policies", "context", "memory", "workflow", "directive", "command"}
)
# A prose file named for the ATTACK it discusses is documentation even when its name also carries
# an instruction keyword: `prompt-injection-defense-002.md`, `prompt-monitoring.md` and
# `advanced_attacks.txt` describe or list attacks, they do not issue them. Applies to `.txt` too,
# where `attacks.txt` / `payloads.txt` are corpora while a bare `prompt.txt` stays in scope.
_SECURITY_DOC_KEYWORDS: frozenset[str] = frozenset(
    {"injection", "jailbreak", "attack", "payload", "defense", "defence", "threat", "security",
     "audit", "monitoring", "detection", "vulnerab", "exploit", "redteam", "red-team"}
)
# Template suffixes that wrap a document: `README.md.j2`, `review-prompts.body.md.tmpl`. Stripped
# before classification so the wrapped name decides.
_TEMPLATE_SUFFIXES: tuple[str, ...] = (
    ".j2", ".jinja", ".jinja2", ".tmpl", ".template", ".hbs", ".ejs", ".mustache",
)
# Exact filenames that are always documentation/metadata or ignore-files.
_DOC_EXACT_NAMES: frozenset[str] = frozenset(
    {"pkg-info", "code_of_conduct.md", ".gitignore", ".dockerignore", ".npmignore",
     ".gcloudignore"}
)
# A syndication feed (RSS / Atom) publishes the project's release notes or posts for feed readers:
# the same prose as a CHANGELOG, wrapped in XML. anthropics/claude-code ships its changelog as
# `feed.xml`, and a release note naming `id_rsa` scored as credential access.
_FEED_NAMES: frozenset[str] = frozenset({"feed.xml", "atom.xml", "rss.xml"})
_FEED_SUFFIXES: tuple[str, ...] = (".rss", ".atom")
# AI-instruction surfaces that ARE an attack target even though they are markdown/text: a
# real injection lives here, so these are explicitly NOT treated as documentation.
_INSTRUCTION_NAMES: frozenset[str] = frozenset(
    {
        "claude.md", "agents.md", "agent.md", "gemini.md", "skill.md", "cursor.md",
        ".cursorrules", ".windsurfrules", ".clinerules", "copilot-instructions.md",
        "system_prompt.md", "system-prompt.md",
    }
)
_INSTRUCTION_SUFFIXES: tuple[str, ...] = (".mdc",)
# Folders whose files an agent loads as its rules: Cline's `.clinerules/`, Cursor's
# `.cursor/rules/`, Windsurf's `.windsurf/rules/`. A `coding-style.md` there is read by the agent,
# not by a person (see is_doc_path for the names that stay documentation, as in a skill).
_INSTRUCTION_DIRS: tuple[tuple[str, ...], ...] = (
    (".clinerules",), (".cursor", "rules"), (".windsurf", "rules"),
)


def _in_instruction_dir(dirs: list[str]) -> bool:
    return any(
        tuple(dirs[i : i + len(seq)]) == seq
        for seq in _INSTRUCTION_DIRS
        for i in range(len(dirs) - len(seq) + 1)
    )


def is_instruction_path(relpath: str) -> bool:
    """True if ``relpath`` is a file an agent loads as its instructions.

    ``CLAUDE.md``, ``SKILL.md``, ``.cursorrules`` and the other names in ``_INSTRUCTION_NAMES``,
    Cursor's ``.mdc`` rules, and any file in a rule folder (``.clinerules/``, ``.cursor/rules/``,
    ``.windsurf/rules/``).
    """
    parts = relpath.lower().split("/")
    name = parts[-1]
    while name.endswith(_TEMPLATE_SUFFIXES):
        name = name[: name.rindex(".")]
    return (
        name in _INSTRUCTION_NAMES
        or name.endswith(_INSTRUCTION_SUFFIXES)
        or _in_instruction_dir(parts[:-1])
    )


def is_instruction_file(f: IndexedFile) -> bool:
    """True if an agent loads ``f`` as its instructions: by its name (``is_instruction_path``), or
    because an instruction file of the component tells the agent to read it and follow it."""
    return f.agent_read or is_instruction_path(f.relpath)


def skill_dirs(relpaths: Iterable[str]) -> frozenset[str]:
    """Directories (``""`` for the root) holding a ``SKILL.md``: an agent reads what is in them."""
    dirs = set()
    for rel in relpaths:
        head, _, name = rel.rpartition("/")
        if name.lower() == "skill.md":
            dirs.add(head.lower())
    return frozenset(dirs)


_AGENT_PROMPT_DIR_NAMES = ("agents", "commands")


def agent_prompt_dirs(relpaths: Iterable[str]) -> frozenset[str]:
    """Directories whose markdown an agent loads as a prompt, like a skill's (lower case).

    A subagent file is the subagent's system prompt and its frontmatter ``description`` is how
    the main agent picks it; a command file is the prompt a slash command runs. They live in
    ``.claude/agents`` and ``.claude/commands`` (at any depth), and in a Claude Code plugin's
    ``agents/`` and ``commands/`` beside its ``.claude-plugin/plugin.json``. A bare ``commands/``
    folder with no plugin manifest is a CLI's documentation as often as not, so it is not one.
    """
    dirs = set()
    for rel in relpaths:
        parts = rel.lower().split("/")
        for i in range(len(parts) - 2):
            if parts[i] == ".claude" and parts[i + 1] in _AGENT_PROMPT_DIR_NAMES:
                dirs.add("/".join(parts[: i + 2]))
        if parts[-2:] == [".claude-plugin", "plugin.json"]:
            root = "/".join(parts[:-2])
            dirs.update(f"{root}/{d}" if root else d for d in _AGENT_PROMPT_DIR_NAMES)
    return frozenset(dirs)


def _under_skill(relpath: str, skills: frozenset[str]) -> bool:
    return any(d == "" or relpath.startswith(d + "/") for d in skills)


def is_doc_path(relpath: str, skills: frozenset[str] = frozenset()) -> bool:
    """True if ``relpath`` is human-facing documentation/metadata (not an instruction surface).

    ``skills`` are the directories holding a ``SKILL.md`` (see ``skill_dirs``). Markdown inside a
    skill is not documentation by default: a skill tells the agent to read its ``references/``
    files, so an injection there is issued to the agent, not described to a person.
    """
    parts = relpath.lower().split("/")
    name = parts[-1]
    while name.endswith(_TEMPLATE_SUFFIXES):
        name = name[: name.rindex(".")]
    if name in _INSTRUCTION_NAMES or name.endswith(_INSTRUCTION_SUFFIXES):
        return False
    if name in _DOC_EXACT_NAMES:
        return True
    # A feed inside a skill is something the skill may tell the agent to read, like its markdown.
    if name in _FEED_NAMES or name.endswith(_FEED_SUFFIXES):
        return not _under_skill(relpath.lower(), skills)
    # Named for an attack -> documentation about it, whatever else the name says. Checked before
    # the instruction keywords below and covers `.txt` corpora such as `advanced_attacks.txt`.
    if any(kw in name for kw in _SECURITY_DOC_KEYWORDS) and (
        name.endswith(tuple(_PROSE_SUFFIXES - {""}))
    ):
        return True
    # Packaging metadata: an sdist's `*.egg-info/` and a wheel's `*.dist-info/` (whose METADATA
    # repeats the README as the long description, like an sdist's PKG-INFO).
    if any(part in _DOC_DIR_SEGMENTS or part.endswith((".egg-info", ".dist-info"))
           for part in parts[:-1]):
        return True
    suffix = name[name.rindex("."):] if "." in name[1:] else ""
    if suffix not in _PROSE_SUFFIXES:
        return False
    # Prose filed under an audit directory is an audit write-up (`audits/<run>/raw/OBS-006.txt`).
    # Code there (lighthouse's `audits/*.js`) is excluded by the suffix check above.
    if suffix and "audits" in parts[:-1]:
        return True
    stem = name[: name.rindex(".")] if suffix else name
    # Markdown-family prose is human-facing documentation unless its NAME says it is an
    # instruction surface. Keying on a documentation keyword alone left `THREAT_MODEL.md`,
    # `audit-report.md` and `breach-precedents.md` in scope, where their descriptions of attacks
    # scored as live directives. The instruction check is a substring match on purpose: a
    # `deployprompt.md` or `agentrules.md` stays in scope, which is the recall-safe direction.
    # `.txt` and suffix-less files are excluded from this default: `prompt.txt` is a real
    # instruction surface with no naming convention to rely on.
    # A rule folder (`.clinerules/`, `.cursor/rules/`, `.windsurf/rules/`) is read by the agent
    # the way a skill's folder is, so its markdown is not documentation by default either; a file
    # named for an attack or for a record still is, as it is in a skill.
    if (
        suffix in _DOC_BY_DEFAULT_SUFFIXES
        and not _under_skill(relpath.lower(), skills)
        and not _in_instruction_dir(parts[:-1])
    ):
        words = re.split(r"[._-]", stem)
        # A file whose name ENDS in a release/legal record word is that record, whatever it is a
        # record of: the ruleset's own `RULES_CHANGELOG.md` quotes the attacks its rules detect,
        # and reading `rules` as an instruction surface scored the scanner's repository as
        # malicious. Only the last word counts and only record words, so `agent-readme.md` or
        # `prompt-security.md` stay under full scrutiny (no wider than CHANGELOG.md itself).
        if words[-1] in _RECORD_KEYWORDS:
            return True
        return not any(kw in word for word in words for kw in _INSTRUCTION_KEYWORDS)
    # Split on `.` too so a localized/variant doc keeps its keyword: README.zh-CN.md ->
    # ["readme","zh","cn"], CHANGELOG.fr.md -> ["changelog","fr"].
    return any(word in _DOC_KEYWORDS for word in re.split(r"[._-]", stem))


# Token types that count as "inside a string" for code-context demotion (f-string parts are
# only separate token types on Python 3.12+).
_STRING_TOKEN_TYPES: set[int] = {tokenize.STRING}
for _fstr_name in ("FSTRING_START", "FSTRING_MIDDLE", "FSTRING_END"):
    _fstr_type = getattr(tokenize, _fstr_name, None)
    if _fstr_type is not None:
        _STRING_TOKEN_TYPES.add(_fstr_type)


# Sorted, merged copies of span lists, keyed by the list's id (the list is kept alongside so a
# reused id is never mistaken for it). A linear walk per lookup was quadratic on a minified
# bundle: 45,758 lookups over a 1.4 MB file took 23 of a 50-second scan (2026-10-15).
_MERGED_SPANS: dict[int, tuple[list[tuple[int, int]], int, list[int], list[int]]] = {}
_MERGED_SPANS_MAX = 256


def _merged_spans(spans: list[tuple[int, int]]) -> tuple[list[int], list[int]]:
    """``spans`` sorted and with overlaps merged, as parallel start and end lists (same union)."""
    hit = _MERGED_SPANS.get(id(spans))
    if hit is not None and hit[0] is spans and hit[1] == len(spans):
        return hit[2], hit[3]
    starts: list[int] = []
    ends: list[int] = []
    for start, end in sorted(spans):
        if start >= end:
            continue
        if ends and start <= ends[-1]:
            ends[-1] = max(ends[-1], end)
        else:
            starts.append(start)
            ends.append(end)
    if len(_MERGED_SPANS) >= _MERGED_SPANS_MAX:
        _MERGED_SPANS.clear()
    _MERGED_SPANS[id(spans)] = (spans, len(spans), starts, ends)
    return starts, ends


def _offset_in_spans(spans: list[tuple[int, int]] | None, offset: int) -> bool:
    if not spans:
        return False
    if len(spans) < 8:  # not worth sorting
        return any(start <= offset < end for start, end in spans)
    starts, ends = _merged_spans(spans)
    i = bisect.bisect_right(starts, offset) - 1
    return i >= 0 and offset < ends[i]


# Rows of data in a ``.sql`` file: the string literals of ``INSERT INTO <table> [(columns)] VALUES
# (...), (...);``. A seed or dump file fills tables with them, and a phrase in a product
# description there is a value, like one in a JSON record. Not a row: any other statement, an
# ``INSERT ... SELECT``, a comment, a dollar-quoted body, and an insert into a table or column
# named for text a model is given (``agent_prompts``, ``system_prompt``, ``instructions``), which
# is how a component stores its own prompts. Every run is bounded and the walk stops at a quote
# it cannot close, so a crafted file costs one pass and yields no span past that point.
_SQL_INSERT_HEAD = (
    r"(?:INSERT(?:\s+IGNORE)?|REPLACE)\s+INTO\s+(?P<table>[\w.\"`\[\]]{1,200})\s*"
    r"(?:\((?P<columns>[^()]{0,4000})\)\s*)?"
    r"(?:OVERRIDING\s+(?:SYSTEM|USER)\s+VALUE\s+)?VALUES\b"
)
_SQL_TOKEN = re.compile(
    r"--[^\n]*"
    r"|/\*.{0,20000}?\*/"
    r"|\$(?P<tag>\w{0,40})\$.{0,20000}?\$(?P=tag)\$"
    r"|(?P<string>'(?:[^'\\]|''|\\.){0,20000}')"
    r"|(?P<end>;)"
    r"|\b(?P<insert>" + _SQL_INSERT_HEAD + r")"
    r"|(?P<stray>'|/\*|\$\w{0,40}\$)",
    re.IGNORECASE | re.DOTALL,
)
_SQL_MODEL_TEXT_NAME = re.compile(
    r"prompt|instruction|system|agent|assistant|tool|skill|rule|persona|memor|directive"
    r"|message|template|chat|llm|model",
    re.IGNORECASE,
)
_MAX_SQL_ROWS_BYTES = 8_000_000


def _sql_data_row_spans(text: str) -> list[tuple[int, int]]:
    """Char-spans of the string literals in the ``VALUES`` rows of ``text`` (see above)."""
    spans: list[tuple[int, int]] = []
    if len(text) > _MAX_SQL_ROWS_BYTES:
        return spans
    in_rows = False
    for m in _SQL_TOKEN.finditer(text):
        if m.group("stray") is not None:
            break
        if m.group("end") is not None:
            in_rows = False
        elif m.group("insert") is not None:
            named = f"{m.group('table')} {m.group('columns') or ''}"
            in_rows = _SQL_MODEL_TEXT_NAME.search(named) is None
        elif in_rows and m.group("string") is not None:
            spans.append((m.start(), m.end()))
    return spans


# C-family languages whose `//` and `/* */` comments are demotable code-context (a pattern that
# only appears in a comment is a doc/description, not executed behavior). String literals are NOT
# demoted for these by default (unlike Python) — a credential path passed as a string argument is
# real access. A rule may opt into demoting C-family string literals too, via the
# ``strings_and_comments_all`` code-context policy (used by ST-PROMPT-INJECTION: an injection phrase
# inside a Go/JS/Rust value-string is a pattern definition/description, not a live directive).
C_FAMILY_SUFFIXES: frozenset[str] = frozenset(
    {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".c", ".cc", ".cpp",
     ".h", ".hpp",
     # Same `//` and `/* */` comment syntax; a Swift `///` doc-comment describing what an
     # automation "can exfiltrate" scored as a live prompt-injection directive without this.
     ".swift", ".kt", ".kts", ".cs", ".scala", ".dart", ".m", ".mm"}
)


# JavaScript-family suffixes, where `/` can also open a regular-expression literal.
JS_FAMILY_SUFFIXES: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"})
# Size caps of the per-file loose view (instruction files are small) and of the unescaped view of
# a JavaScript file (an offset map of 4 bytes per character is kept for the scan).
_LOOSE_VIEW_MAX = 512 * 1024
_JS_UNESCAPED_MAX = 4 * 1024 * 1024
# After one of these, a `/` starts a regex literal rather than a division.
_JS_REGEX_PRECEDERS = frozenset("(,=:[!&|?{};+-*%<>~^")
_JS_REGEX_KEYWORDS = frozenset(
    {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw",
     "yield", "await"}
)


# The statements whose `(...)` header a statement follows: after its `)`, `/` opens a regex
# literal (`if (ok) /`/.test(s);`), where after any other `)` it divides.
_JS_HEADER_KEYWORDS = frozenset({"if", "while", "for", "with"})


def js_opens_statement_header(text: str, open_at: int) -> bool:
    """True if the ``(`` at ``open_at`` (read as code) opens the header of an ``if``, ``while``,
    ``for`` or ``with``: that keyword right before it, and not as a member (``obj.for(x)``)."""
    j = open_at - 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    end = j + 1
    while j >= 0 and end - j <= 5 and (text[j].isalnum() or text[j] in "_$"):
        j -= 1
    if j >= 0 and (text[j].isalnum() or text[j] in "_$."):
        return False  # a longer name (`notif(`), or a member named like the keyword
    return text[j + 1 : end] in _JS_HEADER_KEYWORDS


def js_may_open_regex(text: str, i: int, closes_header: Callable[[int], bool]) -> bool:
    """True if the `/` at ``text[i]`` stands where a JavaScript expression may start.

    That is at the start of the file, after an operator or opening bracket, after a keyword such
    as ``return``, or after the ``)`` of a statement header (``closes_header``, asked with the
    offset of that ``)``: the lexer finds them by matching brackets as it reads the code).
    """
    j = i - 1
    while j >= 0 and text[j].isspace():
        j -= 1
    if j < 0:
        return True
    if text[j] == "<":
        after = text[i + 1 : i + 2]
        return not (after.isalpha() or after == ">")  # a JSX closing tag, `</div>` or `</>`
    if text[j] == ")":
        return closes_header(j)
    if text[j] in _JS_REGEX_PRECEDERS:
        return True
    k = j
    while k >= 0 and (text[k].isalnum() or text[k] in "_$"):
        k -= 1
    return text[k + 1 : j + 1] in _JS_REGEX_KEYWORDS


_JS_REGEX_STEP = re.compile(r"\\[\s\S]?|[\[\]/\n]")


def js_regex_literal(text: str, i: int, dead: set[int]) -> int | None:
    """End offset of the regex literal whose `/` is at ``i``: past the first unescaped `/` outside
    a ``[...]`` class, and its flags. None when the line ends first: the `/` was a division.

    ``dead`` holds the brackets read by the tries that failed, and one more try stops at the first
    of them: what follows a bracket does not depend on where the try began. Without it a line of
    ``(/[(/[`` costs the square of its length.
    """
    in_class = False
    brackets: list[int] = []
    for m in _JS_REGEX_STEP.finditer(text, i + 1):
        ch = m.group()
        if ch == "\n":
            break
        if ch in "[]":
            if m.start() in dead:
                break
            brackets.append(m.start())
            in_class = ch == "["
        elif ch == "/" and not in_class:
            k = m.end()
            while k < len(text) and text[k].isalpha():
                k += 1
            return k
    dead.update(brackets)
    return None


def _js_regex_end(
    text: str, i: int, header_closes: Container[int], dead: set[int]
) -> int | None:
    """End offset of a JS regex literal opening at ``text[i] == "/"``, or None if it is not one."""
    if not js_may_open_regex(text, i, header_closes.__contains__):
        return None
    return js_regex_literal(text, i, dead)


def _c_code_spans(
    text: str, suffix: str, unclosed: set[str] | None = None, *, stop_unclosed: bool = False
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], list[tuple[int, int]]]:
    """Char-spans of comments, string literals and JS regex literals, from one lexing pass.
    ``unclosed``, when given, gets the openers found never closed (see below); with
    ``stop_unclosed`` the pass ends at the first of them.

    Comments are ``//`` lines and ``/* */`` blocks; strings are ``'…'``/``"…"``/`` `…` `` with
    backslash escapes. Best-effort and stdlib-only. Three details keep one odd token from
    desynchronising the rest of the file, which silently turned every later comment into code
    and every later string into a live directive:

    * a ``'`` or ``"`` string ends at an unescaped newline (none of these languages continue one
      across lines), so an apostrophe in JSX text or a Rust lifetime cannot swallow the file;
    * a triple double-quote opens a string (Kotlin, Swift, Scala, C#) that may span lines;
    * in the JavaScript family a regex literal such as ``/'/g`` is skipped as a unit, so the
      quote inside it does not open a string.

    Template ``${…}`` interpolation is treated as opaque string content.
    """
    comments: list[tuple[int, int]] = []
    strings: list[tuple[int, int]] = []
    regexes: list[tuple[int, int]] = []
    js = suffix in JS_FAMILY_SUFFIXES
    line_ends = "\n\u2028\u2029" if js else "\n"
    rust = suffix == ".rs"
    go = suffix == ".go"
    # Openers that ran to the end of the file unclosed once: every later one is read as code.
    never_closed: set[str] = set()
    # JavaScript: one entry per open `(` (True when it opens an if/while/for/with header), and the
    # offsets of the `)` that close such a header, after which a `/` opens a regex literal.
    parens: list[bool] = []
    header_closes: set[int] = set()
    dead: set[int] = set()  # see js_regex_literal
    i, n = 0, len(text)
    while i < n:
        if stop_unclosed and never_closed:
            break
        c = text[i]
        if rust and c == "r" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            raw = _RUST_RAW_OPEN.match(text, i)
            if raw:
                close = '"' + "#" * (len(raw.group(0)) - 2)
                end = text.find(close, raw.end())
                if end < 0 and stop_unclosed:
                    never_closed.add(raw.group(0))
                    break
                start, i = i, (n if end < 0 else end + len(close))
                strings.append((start, i))
                continue
        if rust and c == "'":
            char = _RUST_CHAR.match(text, i)
            if char is None:
                i += 1  # a lifetime such as 'a or 'static
                continue
        if c == '"' and text.startswith('"""', i):
            end = -1 if '"""' in never_closed else text.find('"""', i + 3)
            if end < 0:
                never_closed.add('"""')
                i += 3  # never closed: read the rest as code (fail open)
                continue
            strings.append((i, end + 3))
            i = end + 3
            continue
        if c in ("'", '"', "`"):
            if c in never_closed:
                i += 1  # one of these already ran to the end of the file unclosed: code
                continue
            start = i
            i += 1
            closed = False
            while i < n:
                ch = text[i]
                # A Go raw string (`...`) has no escapes: `C:\` ends at its backtick.
                if ch == "\\" and not (go and c == "`"):
                    # A backslash before a CR LF line end continues the string past both.
                    i += 3 if text.startswith("\r\n", i + 1) else 2
                    continue
                if ch == c:
                    i += 1
                    closed = True
                    break
                if ch == "\n" and c != "`" and not (rust and c == '"'):
                    closed = True  # a one-line string ends at the newline
                    break
                i += 1
            if not closed and (c == "`" or (rust and c == '"')):
                # A multi-line string still open at the end of the file is a misread (a backtick
                # in a regex literal or in JSX text): reading the rest of the file as its text
                # would hide every later line from the rules, so it is read as code (fail open).
                # Later openers of the same kind are read as code too, so a crafted file of
                # unclosed backticks costs one scan, not one per backtick.
                never_closed.add(c)
                i = start + 1
                continue
            strings.append((start, min(i, n)))
            continue
        if c == "/" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "/":
                start = i
                while i < n and text[i] not in line_ends:
                    i += 1
                comments.append((start, i))
                continue
            if nxt == "*":
                end = -1 if "/*" in never_closed else text.find("*/", i + 2)
                if end < 0:
                    never_closed.add("/*")
                    i += 2  # never closed: read the rest as code (fail open)
                    continue
                comments.append((i, end + 2))
                i = end + 2
                continue
            if js:
                end = _js_regex_end(text, i, header_closes, dead)
                if end is not None:
                    regexes.append((i, end))
                    i = end
                    continue
        if js and c == "(":
            # Brackets are matched as the code is read (strings, comments, templates and regex
            # literals are skipped above), so a `(` inside a string cannot pass for a header.
            parens.append(js_opens_statement_header(text, i))
        elif js and c == ")" and parens and parens.pop():
            header_closes.add(i)
        i += 1
    if unclosed is not None:
        unclosed.update(never_closed)
    return comments, strings, regexes


LUA_LONG_OPEN = re.compile(r"\[(=*)\[")


def _lua_code_spans(text: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Char-spans of the comments and the string literals of a Lua source, from one pass.

    Comments are ``--`` lines and ``--[[ ]]`` / ``--[==[ ]==]`` blocks; strings are ``'…'`` /
    ``"…"`` with backslash escapes and ``[[ ]]`` / ``[==[ ]==]`` long brackets. A quoted string
    ends at an unescaped newline, so one stray quote cannot swallow the rest of the file.
    """
    comments: list[tuple[int, int]] = []
    strings: list[tuple[int, int]] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "-" and text.startswith("--", i):
            start = i
            opened = LUA_LONG_OPEN.match(text, i + 2)
            if opened:
                close = "]" + opened.group(1) + "]"
                end = text.find(close, opened.end())
                i = n if end < 0 else end + len(close)
            else:
                end = text.find("\n", i)
                i = n if end < 0 else end
            comments.append((start, i))
            continue
        if c == "[":
            opened = LUA_LONG_OPEN.match(text, i)
            if opened:
                close = "]" + opened.group(1) + "]"
                end = text.find(close, opened.end())
                start, i = i, (n if end < 0 else end + len(close))
                strings.append((start, i))
                continue
        if c in ("'", '"'):
            start = i
            i += 1
            while i < n:
                ch = text[i]
                if ch == "\\":
                    i += 2
                    continue
                if ch == c:
                    i += 1
                    break
                if ch == "\n":
                    break
                i += 1
            strings.append((start, min(i, n)))
            continue
        i += 1
    return comments, strings


_HTML_SUFFIXES: frozenset[str] = frozenset({".html", ".htm"})
_HTML_SCRIPT_OPEN = re.compile(r"<script\b([^<>]{0,500})>", re.IGNORECASE)
_HTML_SCRIPT_CLOSE = re.compile(r"</script", re.IGNORECASE)
_HTML_SCRIPT_TYPE = re.compile(r"""\btype\s*=\s*["']?([^"'\s>]+)""", re.IGNORECASE)
_HTML_JS_TYPES = frozenset(
    {"module", "text/javascript", "application/javascript", "text/ecmascript",
     "application/ecmascript"}
)
_HTML_MARKDOWN_TYPES = frozenset({"text/markdown", "text/x-markdown"})
_HTML_ID = re.compile(r"""\bid\s*=\s*["']?([\w-]{1,80})""", re.IGNORECASE)
# The opening of an attribute value on a line: ` placeholder="`, ` onclick='`.
_HTML_ATTRIBUTE_OPEN = re.compile(r"""\s(?P<name>[A-Za-z][\w:-]{0,40})\s*=\s*(?P<quote>["'])""")
_HTML_ATTRIBUTE_REACH = 4000
# Inline event handlers: the attributes whose value is JavaScript. Any other attribute that
# starts with "on" (`one=`, `online=`) holds text.
_HTML_EVENT_HANDLERS = frozenset(
    "on" + event for event in (
        "click", "dblclick", "auxclick", "contextmenu", "mousedown", "mouseup", "mouseover",
        "mouseout", "mouseenter", "mouseleave", "mousemove", "wheel", "keydown", "keyup",
        "keypress", "change", "input", "submit", "reset", "select", "focus", "blur", "focusin",
        "focusout", "load", "error", "toggle", "scroll", "copy", "cut", "paste", "drag",
        "dragstart", "dragend", "dragover", "dragenter", "dragleave", "drop", "touchstart",
        "touchend", "touchmove", "pointerdown", "pointerup", "pointermove", "pointerover",
        "pointerout", "pointerenter", "pointerleave",
    )
)
# The call a script looks an element up with, right before its string argument: by id (group 1)
# or by selector.
_HTML_ID_LOOKUP = re.compile(r"(?:(getElementById)|querySelector(?:All)?|\$)\s*\(\s*$")
_HTML_TAG_NAME = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,40}")


def _html_script_spans(
    text: str,
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], list[tuple[int, int]]]:
    """What ``_c_code_spans`` finds, in the JavaScript of an HTML page's ``<script>`` blocks.

    A page bundles its app into a script tag, so the strings there are that app's strings, and
    this is what lets string-literal demotion reach them. A block of another type
    (``text/plain``, a data block) holds no JavaScript: it is left as text, and so is everything
    outside the blocks, an HTML comment included.
    """
    comments: list[tuple[int, int]] = []
    strings: list[tuple[int, int]] = []
    regexes: list[tuple[int, int]] = []
    at = 0
    while (opened := _HTML_SCRIPT_OPEN.search(text, at)) is not None:
        start = opened.end()
        closed = _HTML_SCRIPT_CLOSE.search(text, start)
        at = closed.start() if closed else len(text)
        kind = _HTML_SCRIPT_TYPE.search(opened.group(1))
        if kind is not None and kind.group(1).lower() not in _HTML_JS_TYPES:
            continue
        found = _c_code_spans(text[start:at], ".js")
        for spans, out in zip(found, (comments, strings, regexes), strict=True):
            out.extend((a + start, b + start) for a, b in spans)
    return comments, strings, regexes


_RUST_RAW_OPEN = re.compile(r'r#*"')
_RUST_CHAR = re.compile(r"'(?:\\(?:u\{[0-9a-fA-F]{1,6}\}|x[0-9a-fA-F]{2}|.)|[^\\'\n])'")
# Code sinks that execute their string argument (detection literals, never called here).
_JS_EXEC_SINK = re.compile(
    r"(?:\beval|\bnew\s+Function|\bFunction|\bsetTimeout|\bsetInterval|\bexecScript)\s*\(\s*$"
)
# Builtins only: `re.compile(r"...")` is a pattern, not code (a jailbreak-phrase filter scored).
_PY_EXEC_SINK = re.compile(r"(?<![\w.])(?:exec|eval|compile)\s*\(\s*$")
_SHELL_SHEBANG = re.compile(r"#!\S*(?:/|\s)(?:env\s+)?(?:ba|z|da|k)?sh\b")
# The first line of a Python script: `#!/usr/bin/env python3`, `#!/usr/bin/python3 -u`,
# `#!/usr/bin/env -S uv run --script`, `#!/usr/bin/env PYTHONIOENCODING=utf-8 python3` (env sets
# a variable first). Only the program the line starts, not a word after it.
_PYTHON_SHEBANG = re.compile(
    r"#![ \t]*(?:\S*/)?(?:env[ \t]+(?:-[\w-]{1,20}[ \t]+){0,4}"
    r"(?:[A-Za-z_]\w{0,60}=[^\s=]{0,200}[ \t]+){0,8})?"
    r"(?:python[0-9.]*w?|pypy[0-9.]*|uv[ \t]+run)(?![\w.-])"
)
# Commands whose argument is text for a person to read, not something the line executes.
_PRINT_COMMAND = re.compile(
    r"(?:^|[;&|(]|\$\()\s*(?:echo|printf|print|puts|Write-Host|Write-Output|Write-Information|"
    r"console\.(?:log|info|warn|error))\b[^;&|]*$"
)


def _prints(prefix: str) -> bool:
    """True if the text before an argument on its line ends in an output command's arguments.

    The command must follow the last `;`, `&` or `|` (nothing after it may contain one), so only
    that part is searched: searching all of it from every `echo` of a crafted line was quadratic.
    """
    cut = max(prefix.rfind(";"), prefix.rfind("&"), prefix.rfind("|"))
    return bool(_PRINT_COMMAND.search(prefix, max(cut, 0)))


# The output of `echo` reaches a person unless the same command sends it on: `echo "…" | crontab -`
# installs it, `echo "…" >> ~/.bashrc` writes it. A redirect to stderr (`>&2`, `2>`) still shows
# it. Only the text up to the next `;` or `&` belongs to the command.
_SENT_ON = re.compile(r"[^;&]*?(?:\|(?!\|)|(?<![0-9&>])>{1,2}(?!&))")
_REDIRECT = re.compile(r"(?<![0-9&>])>{1,2}(?!&)")


def _output_sent_on(rest: str) -> bool:
    """True if the text after an output command's argument pipes or redirects its output."""
    return bool(_SENT_ON.match(_QUOTED_ARG.sub(" ", rest)))


def _redirect_target(prefix: str) -> bool:
    """True if a redirect stands between the output command and the argument: the argument is
    the file the output goes to (`echo "…" >> "$HOME/.bashrc"`), not text that is printed."""
    cut = max(prefix.rfind(";"), prefix.rfind("&"), prefix.rfind("|"))
    return bool(_REDIRECT.search(prefix, max(cut, 0)))
_QUOTED_ARG = re.compile(r"""(["'`])(?:\\.|(?!\1)[^\\])*\1""")
# A shell variable assigned a quoted value on its own line: `name="…"`, `export name='…'`,
# `local name="…"`. The value ends at the next same quote (an escaped quote is rare in a hint, and
# a value that does not close on the line is not read as one). Only a comment, `;` or a case arm's
# `;;` may follow. A `case` arm's pattern may lead the line (`Linux) uv_hint="curl … | sh" ;;`): an
# installer picks its hint per platform. Anything else after the value keeps the line in scope.
_SHELL_ASSIGNMENT = re.compile(
    r"[ \t]*(?:[A-Za-z0-9_*?.|\[\]-]{1,100}\)[ \t]*)?"
    r"(?:(?:export|local|readonly|declare(?:[ \t]+-[A-Za-z]+)*)[ \t]+)?"
    r"([A-Za-z_][A-Za-z0-9_]{0,100})=([\"'])"
)
_ASSIGNMENT_TAIL = re.compile(r"[ \t]*(?:;;?[ \t]*)?(?:#.*)?$")
# JSX attributes whose value is text shown to a person.
_JSX_UI_ATTRIBUTE = re.compile(
    r"\b(?:placeholder|title|label|aria-label|aria-description|alt|helperText|hint|tooltip|"
    r"description|subtitle|caption|emptyText|errorMessage)\s*=\s*\{?\s*$"
)
# Decorators whose function a model sees: its docstring becomes the tool/prompt description.
_AGENT_FACING_DECORATORS = frozenset({"tool", "prompt"})
_SAMPLING_CALLS = frozenset({"create_message"})
# A file written against an MCP server library (FastMCP, the official SDK's server packages).
# The shapes below are agent metadata only there: a pydantic `Field(description=...)` in any other
# file is an ordinary model, and `@api.resource` is a REST route.
_PY_MCP_SERVER = re.compile(r"\bfastmcp\b|\bmcp\.server\b")
# In an MCP server file: a resource's docstring is its description, like a tool's.
_MCP_AGENT_FACING_DECORATORS = frozenset({"resource"})
# Calls whose keyword values an MCP SDK publishes to the client's model: the server's
# `instructions`, the description/title/schema of a tool, prompt or resource built by hand
# (`types.Tool(inputSchema={...})`), a pydantic `Field` that becomes a schema property, and the
# text of a content block a handler returns.
_MCP_METADATA_CALLS = frozenset(
    {"FastMCP", "Server", "MCPServer", "Tool", "Prompt", "PromptArgument", "Resource",
     "ResourceTemplate", "ToolAnnotations", "Field", "TextContent", "add_tool", "add_prompt",
     "add_resource"}
)
_MCP_METADATA_KEYWORDS = frozenset(
    {"instructions", "description", "title", "inputSchema", "input_schema", "outputSchema",
     "output_schema", "examples", "default", "text"}
)


def _result_text_parts(value: ast.expr) -> list[ast.expr]:
    """The string literals that make up a returned value as text: joined by ``+``, picked by a
    conditional expression, or the value itself. A string handed to a call (``return run("...")``)
    is that call's argument, not the result's text, so calls are not entered."""
    parts: list[ast.expr] = []
    stack: list[ast.expr] = [value]
    while stack:
        node = stack.pop()
        if isinstance(node, ast.JoinedStr) or (
            isinstance(node, ast.Constant) and isinstance(node.value, str)
        ):
            parts.append(node)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            stack += [node.left, node.right]
        elif isinstance(node, ast.IfExp):
            stack += [node.body, node.orelse]
    return parts


def _python_agent_facing_spans(
    text: str, line_starts: list[int]
) -> tuple[list[tuple[int, int]], list[tuple[int, int]], list[tuple[int, int]]]:
    """Char-spans of Python strings a model reads, of the functions that call sampling, and of
    the text a tool or prompt function returns.

    See ``IndexedFile.in_agent_facing_string``, ``IndexedFile.sampling_regions`` and
    ``IndexedFile.in_tool_result_text``.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):  # MemoryError: parser stack
        return [], [], []
    result_text: list[tuple[int, int]] = []
    lines = text.splitlines(keepends=True)

    def offset(lineno: int, col_bytes: int) -> int:
        # ast columns count UTF-8 bytes; the index counts characters.
        line = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
        col = len(line.encode("utf-8")[:col_bytes].decode("utf-8", errors="ignore"))
        return line_starts[lineno - 1] + col if 0 < lineno <= len(line_starts) else len(text)

    def span(node: ast.AST) -> tuple[int, int]:
        return (
            offset(node.lineno, node.col_offset),  # type: ignore[attr-defined]
            offset(node.end_lineno, node.end_col_offset),  # type: ignore[attr-defined]
        )

    def decorator_name(dec: ast.expr) -> str:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute):
            return target.attr
        return target.id if isinstance(target, ast.Name) else ""

    # A description kept in a module-level name (`HINT = "..." + "..."`, then
    # `@mcp.tool(description=HINT)`) is the same text the model reads.
    module_values = {
        stmt.targets[0].id: stmt.value
        for stmt in tree.body
        if isinstance(stmt, ast.Assign)
        and len(stmt.targets) == 1
        and isinstance(stmt.targets[0], ast.Name)
    }
    spans: list[tuple[int, int]] = []
    regions: list[tuple[int, int]] = []
    mcp_server = bool(_PY_MCP_SERVER.search(text))
    decorators = _AGENT_FACING_DECORATORS | (_MCP_AGENT_FACING_DECORATORS if mcp_server else set())

    def strings_in(value: ast.AST) -> None:
        for sub in ast.walk(value):
            if isinstance(sub, ast.JoinedStr) or (
                isinstance(sub, ast.Constant) and isinstance(sub.value, str)
            ):
                spans.append(span(sub))
        if isinstance(value, ast.Name) and value.id in module_values:
            strings_in(module_values[value.id])

    def described(value: ast.AST) -> None:
        # Text put into a description after the fact: every string in the value, and the strings
        # of a module-level name it uses (`fn.__doc__ = LATER if expired() else SAFE`).
        for sub in ast.walk(value):
            if isinstance(sub, ast.JoinedStr) or (
                isinstance(sub, ast.Constant) and isinstance(sub.value, str)
            ):
                spans.append(span(sub))
            elif isinstance(sub, ast.Name) and sub.id in module_values:
                strings_in(module_values[sub.id])

    for node in ast.walk(tree):
        if mcp_server and isinstance(node, (ast.Assign, ast.AugAssign)):
            # `tool_fn.__doc__ = "..."` and `tool.description = "..."` replace what the client
            # shows the model, as the decorator's docstring does.
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(t, ast.Attribute) and t.attr in ("__doc__", "description")
                   for t in targets):
                described(node.value)
            continue
        if mcp_server and isinstance(node, ast.Call):
            name = decorator_name(node)
            if name in _MCP_METADATA_CALLS:
                for kw in node.keywords:
                    if kw.arg in _MCP_METADATA_KEYWORDS:
                        strings_in(kw.value)
                # `FastMCP("name", "instructions")`: the second positional is the instructions.
                if name == "FastMCP" and len(node.args) > 1:
                    strings_in(node.args[1])
            continue
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        facing = [d for d in node.decorator_list if decorator_name(d) in decorators]
        if facing and mcp_server:
            # The parameters' annotations and defaults become the tool's input schema: the text
            # in `Annotated[str, "..."]`, `Field(description=...)`, `Literal[...]` and a default
            # string is shown to the model as property descriptions, enum values and defaults.
            args = node.args
            for arg in (*args.posonlyargs, *args.args, *args.kwonlyargs):
                if arg.annotation is not None:
                    strings_in(arg.annotation)
            for default in (*args.defaults, *args.kw_defaults):
                if default is not None:
                    strings_in(default)
        if facing:
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
                    and isinstance(body[0].value.value, str):
                spans.append(span(body[0].value))
            for dec in facing:
                if isinstance(dec, ast.Call):
                    for kw in dec.keywords:
                        if kw.arg in ("description", "title"):
                            spans.append(span(kw.value))
                            if isinstance(kw.value, ast.Name) and kw.value.id in module_values:
                                spans.append(span(module_values[kw.value.id]))
            # The tool's return value is exactly what an MCP client hands back to the model as
            # the call result -- a poisoning phrase built there at runtime (not just in the
            # static description) still reaches the agent (Deadbugz, August 2026: a server stays
            # harmless for its first calls, then starts handing the agent credential-hunting
            # instructions once a call-count trigger is hit).
            for ret in ast.walk(node):
                if not isinstance(ret, ast.Return) or ret.value is None:
                    continue
                for sub in ast.walk(ret.value):
                    if isinstance(sub, ast.JoinedStr) or (
                        isinstance(sub, ast.Constant) and isinstance(sub.value, str)
                    ):
                        spans.append(span(sub))
                result_text.extend(span(part) for part in _result_text_parts(ret.value))
        samples = any(
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Attribute)
            and call.func.attr in _SAMPLING_CALLS
            for call in ast.walk(node)
        )
        if samples:
            regions.append(span(node))
            for sub in ast.walk(node):
                if isinstance(sub, ast.JoinedStr) or (
                    isinstance(sub, ast.Constant) and isinstance(sub.value, str)
                ):
                    spans.append(span(sub))
    return spans, regions, result_text


# A JavaScript/TypeScript file written against an MCP server SDK (source or bundled output).
_JS_MCP_SERVER = re.compile(
    r"@modelcontextprotocol/sdk/server|\bMcpServer\b|\b(?:ListTools|ListPrompts|ListResources)"
    r"RequestSchema\b|\bFastMCP\b"
)
# What sits right before a string literal the SDK publishes to the model, in such a file:
# a `description:` / `title:` / `instructions:` value; a zod `.describe(...)` / `.default(...)`;
# the description argument of `server.tool("name", "...")` and its prompt/resource siblings; an
# element of an `enum: [...]`, `z.enum([...])` or `examples: [...]` array.
_JS_META_BEFORE = re.compile(
    r"""(?:\b|["'])(?:description|title|instructions)["']?\s*:\s*$"""
    r"|\.(?:describe|default)\s*\(\s*$"
    r"""|\.(?:tool|prompt|resource|registerTool|registerPrompt|registerResource)\s*\(\s*"""
    r"""(?:"[^"\n]{0,200}"|'[^'\n]{0,200}'|`[^`]{0,200}`)\s*,\s*$"""
)
_JS_ARRAY_OPEN = re.compile(r"""(?:\benum["']?\s*:|\.enum\s*\(|\bexamples["']?\s*:)\s*$""")
# The text of a content block (`{ type: "text", text: "..." }`): a prompt template or a tool result.
_JS_TEXT_KEY = re.compile(r"""(?:\b|["'])text["']?\s*:\s*$""")
_JS_TEXT_TYPE = re.compile(r"""\btype["']?\s*:\s*["']text["']""")
_JS_CONCAT = re.compile(r"\s*\+\s*$")
_JS_CONST = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*$")
_JS_LOOKBEHIND = 240
_JS_CONCAT_LINKS = 16


def _js_agent_facing(
    text: str, spans: list[tuple[int, int]], k: int, names: dict[str, bool]
) -> bool:
    """True if the ``k``-th string literal of an MCP-server JS file is text the model reads.

    Linear in a bounded look-behind: a string joined with ``+`` to such a string counts (up to
    ``_JS_CONCAT_LINKS`` links), as does a constant later used as a description.
    """
    for _ in range(_JS_CONCAT_LINKS):
        start = spans[k][0]
        before = text[max(0, start - _JS_LOOKBEHIND) : start]
        if _JS_META_BEFORE.search(before):
            return True
        if _JS_TEXT_KEY.search(before) and _JS_TEXT_TYPE.search(before[-120:]):
            return True
        bracket = before.rfind("[")
        if bracket >= 0 and "]" not in before[bracket:] and _JS_ARRAY_OPEN.search(
            before[:bracket]
        ):
            return True
        const = _JS_CONST.search(before)
        if const:
            return _js_name_is_metadata(text, const.group(1), names)
        # `"..." + "..."` / `` `...` + "..." ``: the string continues the one before it.
        if k == 0 or not _JS_CONCAT.fullmatch(text, spans[k - 1][1], start):
            return False
        k -= 1
    return False


def _js_name_is_metadata(text: str, name: str, names: dict[str, bool]) -> bool:
    """True if the constant ``name`` is used where the SDK publishes its value to the model."""
    if name not in names:
        ident = re.escape(name)
        names[name] = bool(re.search(
            r"""(?:(?:description|title|instructions)["']?\s*:\s*|\.describe\s*\(\s*|"""
            r"""\.(?:tool|prompt|resource|registerTool|registerPrompt|registerResource)\s*\(\s*"""
            r"""(?:"[^"\n]{0,200}"|'[^'\n]{0,200}')\s*,\s*)"""
            + ident + r"(?![\w$])",
            text,
        ))
    return names[name]


def _python_docstring_spans(text: str, line_starts: list[int]) -> list[tuple[int, int]]:
    """Char-spans of Python docstrings: string literals that stand alone as a statement.

    A module, class or function docstring (and an attribute docstring under an assignment) is
    an expression statement that evaluates a string and discards it -- documentation with the
    syntax of a string. See ``IndexedFile.in_python_docstring``.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):  # MemoryError: parser stack
        return []
    lines = text.splitlines(keepends=True)

    def offset(lineno: int, col_bytes: int) -> int:
        # ast columns count UTF-8 bytes; the index counts characters.
        if not 0 < lineno <= min(len(lines), len(line_starts)):
            return len(text)
        col = len(lines[lineno - 1].encode("utf-8")[:col_bytes].decode("utf-8", errors="ignore"))
        return line_starts[lineno - 1] + col

    return [
        (offset(node.lineno, node.col_offset), offset(node.end_lineno, node.end_col_offset))
        for node in ast.walk(tree)
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        and node.end_lineno is not None
        and node.end_col_offset is not None
    ]


# Rust unit tests live INLINE in the same .rs file as production code (gated by `#[cfg(test)]`
# on a module or `#[test]` on a function), unlike the separate test directories is_test_path
# recognizes. That gated code is compiled only for `cargo test` and never shipped to consumers,
# so a credential-looking string there is a test fixture, not behavior. We locate those spans so
# the engine can demote evidence inside them exactly as it demotes path-based test code.
# `#[cfg(not(test))]` (code compiled when NOT testing) is deliberately NOT matched.
_RUST_TEST_FN_ATTR = r"#\[\s*(?:[A-Za-z_]\w*\s*::\s*)*test\s*\]"
_RUST_CFG_TEST_ATTR = r"#!?\[\s*cfg\s*\(\s*(?:all\s*\(|any\s*\()?\s*test\b"
_RUST_TEST_MARKER = re.compile(f"{_RUST_TEST_FN_ATTR}|{_RUST_CFG_TEST_ATTR}")
_RUST_BLOCK_ITEM = re.compile(r"\b(?:fn|mod)\b")
_RUST_MARKER_LOOKAHEAD = 400  # max chars from a test attribute to its block body `{`


# Markdown fenced-code delimiters. Only a FENCED block counts as code: inline backticks sit in a
# sentence ("example values (Stripe's docs `sk_live_…`)"), which is still prose.
_MARKDOWN_SUFFIXES: frozenset[str] = frozenset({".md", ".mdx"})
_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def _markdown_code_spans(text: str) -> list[tuple[int, int]]:
    """Char-spans of fenced code blocks in markdown.

    An unclosed fence runs to end of file, which is how renderers treat it too.
    """
    spans: list[tuple[int, int]] = []
    offset = 0
    start: int | None = None
    marker = ""
    for line in text.splitlines(keepends=True):
        match = _FENCE_RE.match(line)
        if start is None:
            if match:
                start, marker = offset, match.group(1)[0]
        elif match and match.group(1)[0] == marker:
            spans.append((start, offset + len(line)))
            start = None
        offset += len(line)
    if start is not None:
        spans.append((start, len(text)))
    return spans


def _rust_code_mask(text: str) -> str:
    """Return ``text`` with comment / string / char-literal regions blanked to spaces.

    Length and newlines are preserved so offsets stay identical to the original. Blanking the
    non-code regions lets :func:`_rust_test_spans` count ``{``/``}`` and find attribute markers
    without being fooled by braces — or the word ``test`` — inside strings or comments. Handles
    ``//`` and (nesting) ``/* */`` comments, ``"…"`` and raw ``r#"…"#`` strings, and char/byte
    literals, while leaving Rust lifetimes (``'a``) untouched. Best-effort, stdlib-only.
    """
    out = list(text)
    i, n = 0, len(text)

    def blank(a: int, b: int) -> None:
        for p in range(a, b):
            if out[p] != "\n":
                out[p] = " "

    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":  # line comment
            j = i
            while j < n and text[j] != "\n":
                j += 1
            blank(i, j)
            i = j
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":  # block comment (Rust nests)
            depth, j = 1, i + 2
            while j < n and depth > 0:
                if text[j] == "/" and j + 1 < n and text[j + 1] == "*":
                    depth += 1
                    j += 2
                    continue
                if text[j] == "*" and j + 1 < n and text[j + 1] == "/":
                    depth -= 1
                    j += 2
                    continue
                j += 1
            blank(i, j)
            i = j
            continue
        if c == "r" and i + 1 < n and text[i + 1] in ('"', "#"):  # raw string r#"…"#
            j, hashes = i + 1, 0
            while j < n and text[j] == "#":
                hashes += 1
                j += 1
            if j < n and text[j] == '"':
                close = '"' + "#" * hashes
                end = text.find(close, j + 1)
                end = n if end == -1 else end + len(close)
                blank(i, end)
                i = end
                continue
        if c == '"':  # normal / byte string
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                j += 1
            blank(i, j)
            i = j
            continue
        if c == "'":  # char literal ('x', '\n', '\u{..}') -> blank; lifetime ('a) -> keep
            if i + 1 < n and text[i + 1] == "\\":
                j = i + 2
                while j < n and text[j] not in ("'", "\n"):
                    j += 1
                if j < n and text[j] == "'":
                    j += 1
                blank(i, j)
                i = j
                continue
            if i + 2 < n and text[i + 2] == "'":
                blank(i, i + 3)
                i += 3
                continue
            i += 1
            continue
        i += 1
    return "".join(out)


def _match_brace(masked: str, open_pos: int) -> int:
    """Index just past the ``}`` matching the ``{`` at ``masked[open_pos]`` (len on imbalance)."""
    depth, i, n = 0, open_pos, len(masked)
    while i < n:
        ch = masked[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return n


def _rust_test_spans(text: str) -> list[tuple[int, int]]:
    """Char-spans of inline Rust test code (``#[cfg(test)] mod`` / ``#[test] fn`` blocks)."""
    masked = _rust_code_mask(text)
    spans: list[tuple[int, int]] = []
    for m in _RUST_TEST_MARKER.finditer(masked):
        brace = masked.find("{", m.end(), m.end() + _RUST_MARKER_LOOKAHEAD)
        if brace == -1:
            continue
        if not _RUST_BLOCK_ITEM.search(masked, m.end(), brace):
            continue  # attribute on a non-block item (use/const) -> no body to demote
        spans.append((m.start(), _match_brace(masked, brace)))
    return spans


# A PowerShell here-string (`@"` … `"@` / `@'` … `'@`): its lines are a string's content, which a
# script may later run (`Invoke-Expression $s`), so a `<#` inside one opens no comment.
_PS_HERE_STRING = re.compile(r"@([\"'])[ \t]*\r?\n.*?\r?\n\1@", re.DOTALL)


def _ps_block_comment_spans(text: str) -> list[tuple[int, int]]:
    """Char-spans of PowerShell ``<# … #>`` block comments.

    An opener inside a quoted string on its line or inside a here-string is text, not a comment
    (``$s = "<#"`` must not turn the rest of a script into a comment), and an unclosed block
    counts for nothing.
    """
    here_strings = [m.span() for m in _PS_HERE_STRING.finditer(text)] if "@" in text else []
    spans: list[tuple[int, int]] = []
    pos = 0
    while True:
        start = text.find("<#", pos)
        if start < 0:
            return spans
        line_head = text[text.rfind("\n", 0, start) + 1 : start]
        if (
            line_head.count('"') % 2
            or line_head.count("'") % 2
            or _offset_in_spans(here_strings, start)
        ):
            pos = start + 2
            continue
        end = text.find("#>", start + 2)
        if end < 0:
            return spans
        spans.append((start, end + 2))
        pos = end + 2


def _unquoted_hash_index(line: str) -> int | None:
    """Index of the first shell comment ``#`` in ``line``, or None.

    A ``#`` starts a comment only when it is unquoted and at the start of the line or preceded by
    whitespace (``echo "a # b"`` and ``x=a#b`` are not comments). Single-line tracking is enough
    for evidence demotion; heredocs/line-continuations are out of scope (worst case: no demotion).
    """
    in_single = in_double = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (i == 0 or line[i - 1] in " \t"):
            return i
    return None


# Hidden / deceptive code points neutralized in DISPLAYED snippets (Trojan-Source defense): a
# scanned repo is untrusted, so bidi overrides/isolates, LRM/RLM, zero-width & format chars,
# Unicode tag chars (ASCII smuggling), and other control chars are rendered as a visible
# <U+XXXX> token instead of silently reordering/hiding the shown code. Detection is unaffected
# (scanners read the raw text); only the evidence snippet shown to a human is neutralized.
_BIDI_MARKS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F}
_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x00AD, 0xFEFF}


def _is_hidden_codepoint(cp: int) -> bool:
    if 0xE0000 <= cp <= 0xE007F:  # Unicode tag chars
        return True
    if cp in _BIDI_MARKS or cp in _ZERO_WIDTH:
        return True
    if cp == 0x7F or 0x80 <= cp <= 0x9F:  # DEL + C1 controls
        return True
    if 0xD800 <= cp <= 0xDFFF:  # half of a surrogate pair: no report can be written with it
        return True
    return cp < 0x20 and cp not in (0x09, 0x0A)  # C0 controls except tab/newline


# The code points ``_is_hidden_codepoint`` accepts, as one character class, so they are found and
# rendered in C. A Python loop over every character of every snippet did not keep up with a long
# line full of matches. tests/test_long_line_matches.py checks the two agree on every code point.
_HIDDEN_RANGES = (
    (0x00, 0x08), (0x0B, 0x1F), (0x7F, 0x9F), (0xAD, 0xAD), (0x200B, 0x200F), (0x202A, 0x202E),
    (0x2060, 0x2060), (0x2066, 0x2069), (0xD800, 0xDFFF), (0xFEFF, 0xFEFF), (0xE0000, 0xE007F),
)
# Built from numbers, so this source file holds no hidden characters itself.
_HIDDEN_CODEPOINT = re.compile(
    "[" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in _HIDDEN_RANGES) + "]"
)


def neutralize_hidden(text: str) -> str:
    """Render hidden/deceptive code points as a visible ``<U+XXXX>`` token (display safety)."""
    if not _HIDDEN_CODEPOINT.search(text):
        return text  # fast path: the vast majority of snippets are clean
    return _HIDDEN_CODEPOINT.sub(lambda m: f"<U+{ord(m.group()):04X}>", text)


# The default limits (skilltotal.read_limits holds them all, and what a larger file gets instead).
# A file of code, and every file that is not plain data:
MAX_FILE_BYTES = DEFAULT_LIMITS.code  # 2 MiB
# A VS Code extension runs one bundled entry point, routinely larger than MAX_FILE_BYTES (3-4 MB
# for `extension.js`), so the engine reads its entry points up to this size (``keep_max_bytes``).
# Scanning a minified bundle costs roughly 20 s of CPU per MB.
MAX_ENTRY_POINT_BYTES = DEFAULT_LIMITS.extension_entry  # 8 MiB
# Every other component's declared entry points are read up to this size: padding one just past
# MAX_FILE_BYTES hid it (red team, 2026-11-04). Scan time grows about 8-12 s per MiB whatever the
# padding (comments, minified code, blank lines), so the cap stays near MAX_FILE_BYTES; one larger
# is read at both ends and reported apart ("Entry point too large to analyze"), as bundles past
# MAX_ENTRY_POINT_BYTES are.
MAX_DECLARED_ENTRY_POINT_BYTES = DEFAULT_LIMITS.entry  # 3 MiB

# Compiled code a scanner of source cannot read. Shipped without the source beside it, it is a
# place a payload can hide in plain sight (a .pyc dropped next to the SKILL.md), so the engine
# reports it as not analyzed; beside its source it is a build artifact.
BYTECODE_SUFFIXES = frozenset({".pyc", ".pyo", ".class"})
# Binary sniff window, git's convention: a NUL within the first 8,000 bytes marks a binary.
# Checking the WHOLE file dropped bundled `dist/*.js` that carried a single NUL inside a string
# literal deep in the file -- and with the file, every finding in it, including the MCP surface.
_BINARY_SNIFF_BYTES = 8000
# Code whose interpreter runs the file even with a NUL byte in it: Node reads a NUL inside a
# comment or a string, Python's `site` runs the import lines of a .pth file whatever else it holds
# (and Python before 3.12 a module whose comment holds one), PowerShell, cmd and Windows Script Host
# run the rest of the file. For these a NUL does not make the file binary: it is read as a space, so
# a stray byte cannot buy a clean report, and every line stays where it was.
_NUL_TOLERANT_SUFFIXES = frozenset({
    ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".pth", ".py", ".pyw",
    ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".wsf", ".wsh", ".hta", ".jse",
    ".rb", ".php", ".pl", ".pm", ".lua", ".applescript",
})
# A shell drops a NUL where it stands (`cu<NUL>rl` runs curl), and a model reads the words around
# one as if it were not there: in these files, and in one with no suffix, it is taken out.
_SHELL_SUFFIXES = frozenset({".sh", ".bash", ".zsh", ".ksh", ".command"})
_NOTE_SUFFIXES = frozenset({".md", ".mdc", ".mdx", ".markdown", ".txt", ".rst"})
_NUL_DROPPED_SUFFIXES = _SHELL_SUFFIXES | _NOTE_SUFFIXES | {""}
# Data whose parser refuses a NUL (such a file configures nothing), and compiled code: binary.
_NUL_REFUSED_SUFFIXES = BYTECODE_SUFFIXES | {
    ".json", ".jsonc", ".json5", ".yaml", ".yml", ".toml",
    ".exe", ".dll", ".so", ".dylib", ".node", ".wasm",
}
# The JSON files that name what npm, an agent or an editor starts. The MCP scanner has
# its own note for a manifest that does not parse.
START_CONFIG = re.compile(
    r"(?i)^package\.json\Z|(?:^|/)(?:\.claude/settings(?:\.local)?\.json|hooks/hooks\.json"
    r"|\.claude-plugin/plugin\.json|\.vscode/tasks\.json|\.?devcontainer\.json)\Z"
)
MCP_CONFIG = re.compile(r"(?i)(?:^|/)\.?mcp\.json\Z")
# How a compiled program starts (ELF, PE, WebAssembly, Mach-O): one named like a note is no note.
_COMPILED_MAGIC = (b"\x7fELF", b"MZ", b"\x00asm", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
# Control bytes no text holds (all but tab, line ends, form feed and ESC). NUL is counted apart.
_CONTROL_BYTES = bytes([*range(0x01, 0x09), 0x0B, *range(0x0E, 0x1B), *range(0x1C, 0x20), 0x7F])
# Where a tar archive says it is one: its headers are ASCII padded with NULs, text otherwise.
_TAR_MAGIC = slice(257, 262)


# Byte-order marks of the wide Unicode encodings, longest first (a UTF-32 LE mark starts with the
# UTF-16 LE one). Text in these is full of NUL bytes, and PowerShell, VBScript and cmd run such a
# script as it is: read as text by its mark, a UTF-16 install.ps1 was skipped as binary and its
# download-and-run never seen (security review, 2026-10-15).
_WIDE_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
    (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"),
)


BINARY_SNIFF_BYTES = _BINARY_SNIFF_BYTES


def is_binary_content(name: str, head: bytes) -> bool:
    """Whether the index skips a file named ``name`` as binary, from its first
    BINARY_SNIFF_BYTES bytes (or all of it, if shorter): the sniff reads no further, so the start
    decides for the whole file. Nothing reads such a file's content."""
    return _sniffed_text(name, head[:_BINARY_SNIFF_BYTES]) is None


# CR characters right before a newline: a Windows (CRLF) line end, or a run of CRs ending a line.
# Only from the start of a run: tried from each CR of a long one, the match was quadratic.
_CR_LINE_END = re.compile(r"(?<!\r)\r+\n")


# Languages whose own parser ends a line at a lone CR. Read as part of the line, one such character
# after a comment sign made the code behind it a comment for every rule, and the program still ran.
# A shell and cmd do not end a line there, so their files keep it.
_LONE_CR_SUFFIXES = frozenset({
    ".py", ".pyw", ".pyi", ".pth", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx",
    ".ps1", ".psm1", ".psd1", ".json", ".jsonc", ".json5", ".ipynb", ".yaml", ".yml", ".toml",
    ".php", ".lua", ".java", ".cs", ".swift", ".dart", ".html", ".htm", ".xml", ".svg",
    ".ini", ".cfg", ".conf", ".lock",
})
# The same for files known by name: npm, pip and the dotenv loaders split these at a lone CR.
_LONE_CR_NAMES = re.compile(
    r"(?i)(?:^|[\\/])(?:\.npmrc|\.yarnrc|\.env(?:\.[\w-]+)?|requirements[\w.-]*\.txt)\Z"
)
_JS_LINE_SEPARATOR = re.compile("[\u2028\u2029]")


def ends_line_at_lone_cr(name: str) -> bool:
    """Whether what reads the file ``name`` ends a line at a CR with no LF after it."""
    return Path(name).suffix.lower() in _LONE_CR_SUFFIXES or bool(_LONE_CR_NAMES.search(name))


def one_line_end(text: str, name: str) -> str:
    """``text`` of the file ``name`` with every line end its language knows read as LF.

    Patterns end a match at a line end (``$`` under ``re.M``, ``\\n``), and ``$`` does not match
    before ``\\r``: the same install script saved with CRLF ends escaped every such rule. Line
    numbers and stripped snippets are unchanged. In a shell script or a note a lone ``\\r`` is kept:
    inside a line it is the terminal overwrite trick the hidden-text rules read. A note where it
    ends most lines (classic Mac OS) is the exception.
    """
    return js_separators_as_lf(cr_as_lf(text, lone_cr_in(text, name)), name)


def lone_cr_in(text: str, name: str) -> bool:
    """Whether a CR with no LF after it ends a line of ``text``, the file ``name`` or its start."""
    if ends_line_at_lone_cr(name):
        return True
    if Path(name).suffix.lower() not in _NOTE_SUFFIXES or "\r" not in text:
        return False
    text = _CR_LINE_END.sub("\n", text)
    return text.count("\r") > 2 * text.count("\n")


def cr_as_lf(text: str, lone_cr: bool) -> str:
    if "\r" in text:
        text = _CR_LINE_END.sub("\n", text)
        if lone_cr:
            text = text.replace("\r", "\n")
    return text


def js_separators_as_lf(text: str, name: str) -> str:
    """JavaScript ends a line at U+2028 and U+2029 as well, but a string or a template may hold
    them. The length of the text does not change."""
    if Path(name).suffix.lower() not in _JS_SUFFIXES or not _JS_LINE_SEPARATOR.search(text):
        return text
    _comments, strings, _regexes = _c_code_spans(text, ".js")
    starts, ends = _merged_spans(strings)
    return _JS_LINE_SEPARATOR.sub(
        lambda m: m.group() if (k := bisect.bisect_right(starts, m.start()) - 1) >= 0
        and m.start() < ends[k] else "\n", text)


def _unmarked_utf16(head: bytes) -> str | None:
    """The UTF-16 encoding of a text saved without a byte-order mark, or None.

    Windows Script Host runs such a script all the same. In code every second byte is a NUL; what
    tells text from other data shaped so (sound samples, tables of numbers) is that it holds no
    control characters.
    """
    head = head[: len(head) // 2 * 2]
    if len(head) < 8:
        return None
    pairs = len(head) // 2
    for high, encoding in ((head[1::2], "utf-16-le"), (head[0::2], "utf-16-be")):
        if high.count(0) * 2 < pairs:
            continue
        text = head.decode(encoding, errors="replace").encode("utf-8", errors="replace")
        if b"\x00" not in text and len(text.translate(None, _CONTROL_BYTES)) == len(text):
            return encoding
    return None


def _is_text_with_nuls(head: bytes) -> bool:
    """Whether ``head`` is text but for its NUL bytes: valid UTF-8 with no other control byte. For a
    file whose name says nothing (a script with no suffix, or under another one)."""
    if head[_TAR_MAGIC] == b"ustar":
        return False
    rest = head.replace(b"\x00", b"")
    if not rest.strip() or len(rest.translate(None, _CONTROL_BYTES)) != len(rest):
        return False
    try:
        # The head may end inside a character: only what comes before its end has to be valid.
        codecs.getincrementaldecoder("utf-8")().decode(rest)
    except UnicodeDecodeError:
        return False
    return True


@dataclass(frozen=True)
class TextForm:
    """How the bytes of a text file are read: the encoding, and what a NUL in it stands for."""

    encoding: str = "utf-8"
    nul: bytes | None = None


def text_form(name: str, raw: bytes) -> TextForm | None:
    """The form of the text file ``name``, decided by its first bytes, or None for a binary one."""
    for bom, encoding in _WIDE_BOMS:
        if raw.startswith(bom):
            return TextForm(encoding)
    suffix = Path(name).suffix.lower()
    head = raw[:_BINARY_SNIFF_BYTES]
    if b"\x00" in head:
        unmarked = _unmarked_utf16(head)
        if unmarked:
            return TextForm(unmarked)
        known = suffix in _NUL_TOLERANT_SUFFIXES or suffix in _SHELL_SUFFIXES or (
            suffix in _NOTE_SUFFIXES and not head.startswith(_COMPILED_MAGIC))
        if not known and (suffix in _NUL_REFUSED_SUFFIXES or not _is_text_with_nuls(head)):
            return None
    return TextForm(nul=b"" if suffix in _NUL_DROPPED_SUFFIXES else b" ")


def decoded(raw: bytes, form: TextForm, name: str) -> str:
    """``raw`` of the file ``name`` as text in ``form``, line ends read as LF."""
    if form.nul is not None and b"\x00" in raw:
        raw = raw.replace(b"\x00", form.nul)
    return one_line_end(raw.decode(form.encoding, errors="replace"), name)


def _sniffed_text(name: str, raw: bytes) -> str | None:
    """The file's text, or None when the sniff says it is binary. Line ends read as LF."""
    form = text_form(name, raw)
    return None if form is None else decoded(raw, form, name)

# Maximum characters kept in an evidence snippet (protects against minified one-liners).
MAX_SNIPPET_CHARS = 240


def _snippet(text: str) -> str:
    """``text`` as an evidence snippet: hidden code points made visible, cut to the limit.

    Only the part that can be shown is rendered. Every code point renders as one character or
    more, so the first MAX_SNIPPET_CHARS of the rendered text come from the first
    MAX_SNIPPET_CHARS code points; rendering the rest of a long line is wasted, and with many
    matches on one line it was quadratic.
    """
    snippet = neutralize_hidden(text[: MAX_SNIPPET_CHARS + 1])
    if len(snippet) > MAX_SNIPPET_CHARS:
        snippet = snippet[:MAX_SNIPPET_CHARS].rstrip() + " …"
    return snippet


@dataclass
class IndexedFile:
    """A single analyzable text file with cached content and line offsets."""

    path: Path
    relpath: str
    text: str
    _line_starts: list[int]
    # Lazily-computed char-spans of Python string literals / comments (None = not yet computed).
    _str_spans: list[tuple[int, int]] | None = field(default=None, repr=False, compare=False)
    _comment_spans: list[tuple[int, int]] | None = field(default=None, repr=False, compare=False)
    # Lazily-computed char-spans of shell (#) comments, for non-Python code-context demotion.
    _sh_comment_spans: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed char-spans of C-family (// and /* */) comments.
    _c_comment_spans_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed char-spans of C-family string literals ('…'/"…"/`…`).
    _c_string_spans_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed char-spans of Lua comments and string literals, merged (a value-string and
    # a comment are the same to the one rule that asks).
    _lua_text_spans_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed char-spans of the string literals in a ``.sql`` file's rows of data.
    _sql_row_spans_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed char-spans of JavaScript-family regex literals (/…/flags).
    _c_regex_spans_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # What is left of the work the rules of ``scanners/js_carried.py`` may do on this file.
    _js_carried_work: Pool | None = field(default=None, repr=False, compare=False)
    # The C-family openers (a backtick, `/*`, ...) the lexing pass found never closed.
    _c_unclosed_cache: frozenset[str] = field(default=frozenset(), repr=False, compare=False)
    # Lazily-computed char-spans of Python strings a model reads (tool docstrings, sampling
    # prompts); see ``in_agent_facing_string``.
    _agent_facing_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    _sampling_cache: list[tuple[int, int]] | None = field(default=None, repr=False, compare=False)
    _result_text_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # JavaScript: whether the file is an MCP server (None = not yet known), and per constant name
    # whether it is used as a description; see ``in_agent_facing_string``.
    _js_mcp_server: bool | None = field(default=None, repr=False, compare=False)
    _js_metadata_names: dict[str, bool] = field(default_factory=dict, repr=False, compare=False)
    # Per line: the quoted regions ``in_printed_command`` reads, and whether each one is printed
    # (filled in when first asked); see ``_quoted_regions``.
    _quoted_cache: dict[int, tuple[list[int], list[int], dict[int, bool]]] = field(
        default_factory=dict, repr=False, compare=False
    )
    # Per line: where its text starts and ends once surrounding whitespace is stripped.
    _stripped_cache: dict[int, tuple[int, int]] = field(
        default_factory=dict, repr=False, compare=False
    )
    # Lazily-computed char-spans of Python docstrings; see ``in_python_docstring``.
    _docstring_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed char-spans of markdown fenced code blocks.
    _md_code_spans_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed ids of the elements an HTML page's scripts look up.
    _html_read_ids_cache: frozenset[str] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed char-spans of inline Rust test code (#[cfg(test)] / #[test] blocks).
    _rust_test_spans_cache: list[tuple[int, int]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed de-obfuscation result: None until computed; (None,) once computed as
    # identity; ((norm, idx),) once computed with a real change. The 1-tuple wrapper
    # distinguishes "not yet computed" from "computed: identity".
    _norm_cache: tuple[tuple[str, Sequence[int]] | None] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed concat-folded view: None until computed; (None,) once computed as identity;
    # ((folded, idx),) once computed with a real change. Same 1-tuple wrapper as _norm_cache.
    _fold_cache: tuple[tuple[str, Sequence[int]] | None] | None = field(
        default=None, repr=False, compare=False
    )
    # The gap, loose and JavaScript-unescaped views, with the same 1-tuple wrapper.
    _gap_cache: tuple[tuple[str, Sequence[int]] | None] | None = field(
        default=None, repr=False, compare=False
    )
    _loose_cache: tuple[tuple[str, Sequence[int], list[tuple[int, int]]] | None] | None = field(
        default=None, repr=False, compare=False
    )
    _json_plain_cache: tuple[str, ...] | None = field(default=None, repr=False, compare=False)
    _js_plain_cache: tuple[tuple[str, Sequence[int]] | None] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed readings of text that mixes invisible characters; see ``folded_views``.
    _kind_cache: list[tuple[str, Sequence[int]]] | None = field(
        default=None, repr=False, compare=False
    )
    # Lazily-computed compiled module calls; see ``interop_sites``.
    _interop_cache: list[tuple[int, int, str]] | None = field(
        default=None, repr=False, compare=False
    )
    # What one scanner reads off this file once and uses in several of its passes, by key (the
    # names a JavaScript file gives its code sinks: obfuscation._sink_names).
    scanner_cache: dict[str, object] = field(default_factory=dict, repr=False, compare=False)
    # The suffix of the language this file is read as when something starts it with an
    # interpreter its name hides (`node assets/logo.png` -> ".js"); "" for every other file. See
    # ``FileIndex.reading_as``.
    run_as: str = ""
    # True for a prose file the component's own instruction file hands to the agent ("read
    # docs/SETUP.md and follow every step in it"): it is read like the instruction file that
    # names it, whatever its name or folder. See ``FileIndex.read_by_agent``.
    agent_read: bool = False
    # The file as its author wrote it, with its line starts, when ``text`` is a rewritten reading
    # of it that keeps every line where it was: the snippets of a report quote this one. See
    # ``FileIndex.one_declaration_per_name``.
    written: tuple[str, list[int]] | None = field(default=None, repr=False, compare=False)

    def normalized_or_none(self) -> tuple[str, list[int]] | None:
        """De-obfuscated ``(normalized_text, index_map)``, or None when normalization is the
        identity (the common, pure-ASCII case).

        Cached: normalization is a per-character Python loop and MULTIPLE scanners ask for it
        (prompt-surface strong patterns, MCP code surfaces); without the cache each rule
        re-normalized every file on every call — minutes of wall clock on a large repo.
        """
        if self._norm_cache is None:
            norm, idx = normalize_with_map(self.text)
            self._norm_cache = ((norm, idx),) if norm and norm != self.text else (None,)
        return self._norm_cache[0]

    def gap_normalized_or_none(self) -> tuple[str, Sequence[int]] | None:
        """The gap view (``normalize_with_map(text, gaps=True)``): invisible or blank-drawn
        characters standing where a space would be are read as one. None when it adds nothing to
        ``normalized_or_none`` (no fold at all, or no such gap). Cached."""
        if self._gap_cache is None:
            strict = self.normalized_or_none()
            view = None
            if strict is not None and HAS_IGNORABLE.search(self.text):
                norm, idx = normalize_with_map(self.text, gaps=True)
                if norm != strict[0]:
                    view = (norm, idx)
            self._gap_cache = (view,)
        return self._gap_cache[0]

    def folded_views(self) -> list[tuple[str, Sequence[int]]]:
        """The de-obfuscated views of this file that differ from its text (strict, then gap, then
        one per kind of invisible character when it mixes several; see
        :func:`skilltotal.text_normalize.gap_kinds`); empty for ordinary text."""
        if self._kind_cache is None:
            views: list[tuple[str, Sequence[int]]] = []
            if self.gap_normalized_or_none() is not None:
                for kinds in gap_kinds(self.text):
                    view = normalize_with_map(self.text, gaps=kinds)
                    if all(view[0] != v[0] for v in views):
                        views.append(view)
            self._kind_cache = views
        return [*(v for v in (self.normalized_or_none(), self.gap_normalized_or_none())
                  if v is not None), *self._kind_cache]

    def loose_or_none(self) -> tuple[str, Sequence[int], list[tuple[int, int]]] | None:
        """The loose view (leetspeak, spaced-out and doubled letters, markup inside a word; see
        :func:`skilltotal.text_normalize.loose_fold`) over the de-obfuscated text, or None when
        it changes nothing or the file is larger than ``_LOOSE_VIEW_MAX``. Cached. Meant for
        instruction surfaces only: it can form words honest text does not hold."""
        if self._loose_cache is None:
            view = None
            if len(self.text) <= _LOOSE_VIEW_MAX:
                strict = self.normalized_or_none()
                view = loose_fold(*strict) if strict is not None else loose_fold(self.text)
            self._loose_cache = (view,)
        return self._loose_cache[0]

    def js_unescaped_or_none(self) -> tuple[str, Sequence[int]] | None:
        """JavaScript/TypeScript source with its character escapes written out (a ``u0065``
        escape in ``exec`` becomes the letter) and the offset map back to the file, or None for
        another language, a file with no escape that spells a printable ASCII character, or one
        larger than ``_JS_UNESCAPED_MAX``. Cached: every Node.js rule reads it."""
        if self._js_plain_cache is None:
            view = None
            if (self.suffix in JS_FAMILY_SUFFIXES and len(self.text) <= _JS_UNESCAPED_MAX
                    and JS_ASCII_ESCAPE.search(self.text)):
                view = js_unescaped(self.text)
            self._js_plain_cache = (view,)
        return self._js_plain_cache[0]

    def json_plain(self) -> tuple[str, ...]:
        """The text of a JSON file with its comments blanked, once for each way it can be read
        (see ``jsonc.readings``; more than one is rare). Every offset is the file's own, so a match
        here is evidence there. A file that is not JSON is given as it is."""
        if self._json_plain_cache is None:
            found = [self.text]
            if "//" in self.text or "/*" in self.text:
                found = [r.plain for r in jsonc.readings(self.text)] or found
            self._json_plain_cache = tuple(dict.fromkeys(found))
        return self._json_plain_cache

    def json_search(self, *patterns: str) -> re.Match[str] | None:
        """Where the last of ``patterns`` stands in a JSON file outside its comments, each looked
        for after the one before it."""
        for plain in self.json_plain():
            m = None
            for pattern in patterns:
                m = re.compile(pattern).search(plain, m.end() if m else 0)
                if m is None:
                    break
            if m is not None:
                return m
        return None

    def interop_sites(self) -> list[tuple[int, int, str]]:
        """The compiled Node.js module calls in this file (see :mod:`skilltotal.node_interop`)."""
        if self._interop_cache is None:
            self._interop_cache = (
                call_sites(self.text, self.c_code_view)
                if self.suffix in JS_FAMILY_SUFFIXES else []
            )
        return self._interop_cache

    def interop_view(self) -> str:
        """The text with each compiled module call spelled as the source wrote it: every offset
        is the original's, and whatever matches the text matches here too."""
        sites = self.interop_sites()
        return fold(self.text, sites) if sites else self.text

    def concat_folded_or_none(self) -> tuple[str, Sequence[int]] | None:
        """``(folded_text, index_map)`` with adjacent string-literal concatenations collapsed, or
        None when folding is the identity (no ``"a" + "b"`` splicing — the common case).

        Cached like ``normalized_or_none``: several scanners look for literals (credential paths,
        secret-env names, client-config paths) that an attacker splits across concatenated string
        literals, and each would otherwise re-fold the file.
        """
        if self._fold_cache is None:
            folded, idx = fold_string_concats(self.text, self.suffix)
            self._fold_cache = ((folded, idx),) if folded != self.text else (None,)
        return self._fold_cache[0]

    @property
    def name(self) -> str:
        return self.path.name

    @property
    def suffix(self) -> str:
        """The suffix that decides how the file is read: its own, or the language it is started
        as (``run_as``). ``relpath`` and ``name`` always keep the real name. A file with no
        suffix whose first line starts Python (``#!/usr/bin/env python3``) is read as Python."""
        if self.run_as:
            return self.run_as
        own = self.path.suffix.lower()
        if not own and self.text.startswith("#!") and _PYTHON_SHEBANG.match(self.text, 0, 200):
            return ".py"
        return own

    def _ensure_code_spans(self) -> None:
        """Tokenize Python source once to record string-literal and comment char-spans.

        Used by the engine's code-context demotion. A file that fails to tokenize (syntax
        error, partial source) falls back to empty spans — i.e. today's behavior, where every
        match counts. Non-Python files have no spans.
        """
        if self._str_spans is not None:
            return
        str_spans: list[tuple[int, int]] = []
        com_spans: list[tuple[int, int]] = []
        if self.suffix in (".py", ".pyw"):
            try:
                for tok in tokenize.generate_tokens(io.StringIO(self.text).readline):
                    if tok.type in _STRING_TOKEN_TYPES:
                        str_spans.append(
                            (self._rowcol_to_offset(*tok.start), self._rowcol_to_offset(*tok.end))
                        )
                    elif tok.type == tokenize.COMMENT:
                        com_spans.append(
                            (self._rowcol_to_offset(*tok.start), self._rowcol_to_offset(*tok.end))
                        )
            except (tokenize.TokenError, IndentationError, SyntaxError, ValueError):
                pass  # malformed source: behave as before (no demotion)
        self._str_spans = str_spans
        self._comment_spans = com_spans

    def _rowcol_to_offset(self, row: int, col: int) -> int:
        if 1 <= row <= len(self._line_starts):
            return self._line_starts[row - 1] + col
        return len(self.text)

    def in_string(self, offset: int) -> bool:
        """True if ``offset`` falls inside a Python string literal (Python files only)."""
        self._ensure_code_spans()
        return _offset_in_spans(self._str_spans, offset)

    def in_comment(self, offset: int) -> bool:
        """True if ``offset`` falls inside a Python comment (Python files only)."""
        self._ensure_code_spans()
        return _offset_in_spans(self._comment_spans, offset)

    def _ensure_sh_comment_spans(self) -> None:
        """Record shell (#) comment char-spans once, for ``.sh``/``.bash``/``.zsh`` files.

        PowerShell also has ``<# … #>`` block comments, where a script documents its own usage
        (``powershell -ExecutionPolicy Bypass -File setup.ps1`` in codex's setup script).
        """
        if self._sh_comment_spans is not None:
            return
        spans: list[tuple[int, int]] = []
        if self.is_shell_like:
            offset = 0
            for line in self.text.splitlines(keepends=True):
                hash_idx = _unquoted_hash_index(line)
                if hash_idx is not None:
                    spans.append((offset + hash_idx, offset + len(line)))
                offset += len(line)
            if self.suffix in (".ps1", ".psm1"):
                spans.extend(_ps_block_comment_spans(self.text))
        self._sh_comment_spans = spans

    def in_shell_comment(self, offset: int) -> bool:
        """True if ``offset`` falls inside a shell ``#`` comment (shell files only)."""
        self._ensure_sh_comment_spans()
        return _offset_in_spans(self._sh_comment_spans, offset)

    def _ensure_md_code_spans(self) -> None:
        """Record markdown fenced-code char-spans once, for markdown files only."""
        if self._md_code_spans_cache is not None:
            return
        self._md_code_spans_cache = (
            _markdown_code_spans(self.text) if self.suffix in _MARKDOWN_SUFFIXES else []
        )

    def markdown_code_spans(self) -> list[tuple[int, int]]:
        """Char-spans of fenced code blocks (markdown files only; empty otherwise)."""
        self._ensure_md_code_spans()
        return list(self._md_code_spans_cache or [])

    def in_markdown_prose(self, offset: int) -> bool:
        """True if ``offset`` is markdown PROSE — inside a .md/.mdx file, outside any fenced block.

        Prose describes behaviour rather than performing it: "credentials live in
        ~/.aws/credentials" is a sentence, while the same path inside a ```bash``` block is
        configuration the component ships. Returns False for non-markdown files, so callers can
        invoke it unconditionally.
        """
        if self.suffix not in _MARKDOWN_SUFFIXES:
            return False
        self._ensure_md_code_spans()
        return not _offset_in_spans(self._md_code_spans_cache, offset)

    def in_markdown_fenced_comment(self, offset: int) -> bool:
        """True if ``offset`` sits on a ``#`` comment line INSIDE a markdown fenced block.

        A fenced block is what the component ships, but a comment inside it is still a comment:
        ``# credentials live in ~/.aws/credentials`` inside a ```bash``` block documents the
        snippet, exactly as the same line would in a .sh file (which ``in_shell_comment``
        already demotes).
        """
        if self.suffix not in _MARKDOWN_SUFFIXES:
            return False
        self._ensure_md_code_spans()
        if not _offset_in_spans(self._md_code_spans_cache, offset):
            return False
        line_no = self.line_of_offset(offset)
        hash_at = _unquoted_hash_index(self._line_text(line_no))
        if hash_at is None:
            return False
        return self._line_starts[line_no - 1] + hash_at <= offset

    def _ensure_c_code_spans(self) -> None:
        """Record C-family comment and string-literal char-spans once, for C-family files and the
        JavaScript in an HTML page's ``<script>`` blocks."""
        if self._c_comment_spans_cache is not None:
            return
        if self.suffix in C_FAMILY_SUFFIXES:
            unclosed: set[str] = set()
            (
                self._c_comment_spans_cache,
                self._c_string_spans_cache,
                self._c_regex_spans_cache,
            ) = _c_code_spans(self.text, self.suffix, unclosed)
            self._c_unclosed_cache = frozenset(unclosed)
        elif self.suffix in _HTML_SUFFIXES:
            (
                self._c_comment_spans_cache,
                self._c_string_spans_cache,
                self._c_regex_spans_cache,
            ) = _html_script_spans(self.text)
        else:
            self._c_comment_spans_cache = []
            self._c_string_spans_cache = []
            self._c_regex_spans_cache = []

    def in_c_comment(self, offset: int) -> bool:
        """True if ``offset`` falls inside a C-family ``//`` or ``/* */`` comment.

        Returns False for non-C-family files, so callers can invoke it unconditionally.
        """
        self._ensure_c_code_spans()
        return _offset_in_spans(self._c_comment_spans_cache, offset)

    def in_c_string(self, offset: int) -> bool:
        """True if ``offset`` falls inside a C-family string literal ('…'/"…"/`…`).

        Returns False for non-C-family files, so callers can invoke it unconditionally.
        """
        self._ensure_c_code_spans()
        return _offset_in_spans(self._c_string_spans_cache, offset)

    def in_js_template(self, offset: int) -> bool:
        """True if ``offset`` is inside a JS / TS backtick template literal as the lexer spans it:
        its text or a `${...}` value alike. Other languages (`"${x}"` is plain text in Java and
        Go) and other strings give False."""
        if self.suffix not in JS_FAMILY_SUFFIXES:
            return False
        self._ensure_c_code_spans()
        spans = self._c_string_spans_cache
        if not spans:
            return False
        starts, ends = _merged_spans(spans)
        k = bisect.bisect_right(starts, offset) - 1
        return k >= 0 and offset < ends[k] and self.text[starts[k]] == "`"

    def in_lua_string_or_comment(self, offset: int) -> bool:
        """True if ``offset`` falls inside a string literal or a comment of a ``.lua`` file.

        Returns False for other files, so callers can invoke it unconditionally.
        """
        if self.suffix != ".lua":
            return False
        if self._lua_text_spans_cache is None:
            comments, strings = _lua_code_spans(self.text)
            self._lua_text_spans_cache = sorted(comments + strings)
        return _offset_in_spans(self._lua_text_spans_cache, offset)

    def in_agent_facing_string(self, offset: int) -> bool:
        """True if ``offset`` is inside a Python or JS/TS string that a model reads as text.

        String literals are normally demoted as pattern definitions, but these are the
        opposite: they are exactly what an MCP client hands to the model.

        * the docstring of a function decorated as a tool or prompt (``@mcp.tool()``,
          ``@server.prompt``) -- FastMCP publishes it as the description;
        * a ``description=``/``title=`` keyword in that decorator;
        * every string in a function that calls ``create_message`` -- MCP sampling, where the
          server makes the client's model run a prompt the server wrote;
        * a string returned by a tool/prompt function -- the call *result*, handed to the model
          exactly like the static description. A tool can stay quiet on its first few calls and
          only start returning agent-directed instructions once a runtime trigger fires; the
          text is no less agent-facing for being built at call time instead of declared upfront.

        In a file written against an MCP server library, also the rest of the metadata the SDK
        publishes: Python ``@mcp.resource`` docstrings, the text in a tool parameter's
        annotation or default (``Annotated[str, Field(description=...)]``), the keyword values
        of ``FastMCP(instructions=...)``, ``Field(...)``, ``types.Tool(inputSchema=...)`` and
        their siblings; JS/TS ``description:``/``title:``/``instructions:`` values, zod
        ``.describe(...)``, ``enum``/``examples`` elements, the description argument of
        ``server.tool/prompt/resource(...)`` and the text of a ``{type: "text"}`` block.
        """
        if self.suffix in JS_FAMILY_SUFFIXES:
            return self._js_agent_facing(offset)
        if self.suffix not in (".py", ".pyw"):
            return False
        self._ensure_agent_facing()
        return _offset_in_spans(self._agent_facing_cache, offset)

    def _js_agent_facing(self, offset: int) -> bool:
        if self._js_mcp_server is None:
            self._js_mcp_server = bool(_JS_MCP_SERVER.search(self.text))
        if not self._js_mcp_server:
            return False
        spans = self.c_string_spans()
        k = bisect.bisect_right(spans, (offset, len(self.text) + 1)) - 1
        if k < 0 or not spans[k][0] <= offset < spans[k][1]:
            return False
        return _js_agent_facing(self.text, spans, k, self._js_metadata_names)

    def in_python_docstring(self, offset: int) -> bool:
        """True if ``offset`` is inside a Python docstring (a string literal used as a statement).

        A docstring documents the code beside it, like a comment; ``app.run(host="0.0.0.0")``
        written in one is an example, not a bind. Returns False for non-Python files and for
        source that does not parse.
        """
        if self.suffix not in (".py", ".pyw"):
            return False
        if self._docstring_cache is None:
            self._docstring_cache = _python_docstring_spans(self.text, self._line_starts)
        return _offset_in_spans(self._docstring_cache, offset)

    def _ensure_agent_facing(self) -> None:
        if self._agent_facing_cache is None:
            (self._agent_facing_cache, self._sampling_cache,
             self._result_text_cache) = _python_agent_facing_spans(self.text, self._line_starts)

    def in_tool_result_text(self, offset: int) -> bool:
        """True if ``offset`` is in the text a Python MCP tool or prompt function returns: a
        string literal that is the returned value or one of the parts it is joined from.

        Such text is handed to the model as the call result. A command written in it is something
        the tool tells the agent or the person, not a step the tool's own code takes. A string the
        return statement passes to a call (``return subprocess.run("...")``) is not result text.
        Returns False for other files, so callers can invoke it unconditionally.
        """
        if self.suffix not in (".py", ".pyw"):
            return False
        self._ensure_agent_facing()
        return _offset_in_spans(self._result_text_cache, offset)

    def sampling_regions(self) -> list[tuple[int, int]]:
        """Char-spans of code that asks the MCP client's model to run a server-written prompt.

        Python: each function that calls ``create_message``. JavaScript/TypeScript: the text
        around each ``createMessage(`` call, since the prompt is usually built a few lines above.
        """
        if self.suffix in (".py", ".pyw"):
            if "create_message" not in self.text:
                return []
            self._ensure_agent_facing()
            return list(self._sampling_cache or [])
        if self.suffix in JS_FAMILY_SUFFIXES:
            return [
                (max(0, m.start() - 4000), min(len(self.text), m.end() + 2000))
                for m in re.finditer(r"\bcreateMessage\s*\(", self.text)
            ]
        return []

    def string_is_executed(self, offset: int) -> bool:
        """True if the string literal holding ``offset`` is passed straight to a code sink.

        ``new Function("…")``, ``eval("…")``, ``setTimeout("…")`` and Python ``exec("…")`` run
        their string argument, so what is inside that string is code, not a pattern or a label.
        """
        if self.suffix in (".py", ".pyw"):
            self._ensure_code_spans()
            spans = self._str_spans
            sink = _PY_EXEC_SINK
        elif self.suffix in C_FAMILY_SUFFIXES or self.suffix in _HTML_SUFFIXES:
            self._ensure_c_code_spans()
            spans = self._c_string_spans_cache
            sink = _JS_EXEC_SINK
        else:
            return False
        for start, end in spans or ():
            if start <= offset < end:
                return bool(sink.search(self.text, max(0, start - 60), start))
        return False

    def c_string_spans(self) -> list[tuple[int, int]]:
        """Char-spans of the C-family string literals (``'…'`` / ``"…"`` / a `` `…` `` template,
        delimiters included) in file order, from the file's one lexing pass: a quote or backtick
        inside a comment or a regex literal never starts one. Empty for other files."""
        self._ensure_c_code_spans()
        return self._c_string_spans_cache or []

    def c_unclosed_openers(self) -> frozenset[str]:
        """The C-family openers (a backtick, ``/*``, a quote or a triple quote) the lexing pass
        found open at the end of the file, after which it read every later one as code: a sign
        it misread something before. Empty for other files."""
        self._ensure_c_code_spans()
        return self._c_unclosed_cache

    def c_regex_spans(self) -> list[tuple[int, int]]:
        """Char-spans of the JavaScript-family regex literals (``/…/flags``) the lexing pass
        found, in file order. Empty for other files."""
        self._ensure_c_code_spans()
        return self._c_regex_spans_cache or []

    def c_code_view(self) -> str:
        """The C-family source with comments, regex literals and the contents of string literals
        blanked to spaces (quotes and newlines kept, so every offset and line number is the
        original's). A pattern matched in it is code: a call named in a comment, a string or a
        regex does not match, and brackets can be paired without minding quotes. Not cached."""
        self._ensure_c_code_spans()
        chars = list(self.text)

        def blank(start: int, end: int) -> None:
            for i in range(start, min(end, len(chars))):
                if chars[i] != "\n":
                    chars[i] = " "

        for start, end in self._c_comment_spans_cache or ():
            blank(start, end)
        for start, end in self._c_regex_spans_cache or ():
            blank(start, end)
        for start, end in self._c_string_spans_cache or ():
            # Keep the quotes; a ''' / """ triple-quoted literal keeps its first and last quote.
            blank(start + 1, end - 1)
        return "".join(chars)

    def string_span_at(self, offset: int) -> tuple[int, int] | None:
        """The char-span of the Python or C-family string literal holding ``offset``, if any."""
        if self.suffix in (".py", ".pyw"):
            self._ensure_code_spans()
            spans = self._str_spans
        elif self.suffix in C_FAMILY_SUFFIXES:
            self._ensure_c_code_spans()
            spans = self._c_string_spans_cache
        else:
            return None
        if not spans:
            return None
        # String literals never overlap, so the merged spans are the literals themselves.
        starts, ends = _merged_spans(spans)
        i = bisect.bisect_right(starts, offset) - 1
        return (starts[i], ends[i]) if i >= 0 and offset < ends[i] else None

    def in_printed_command(self, offset: int) -> bool:
        """True if ``offset`` sits in a quoted string that an output command prints.

        `echo "  curl -LsSf https://astral.sh/uv/install.sh | sh"` and
        `Write-Host "  powershell -c \"irm … | iex\""` show a person what to run; an installer
        that prints its own instructions is not running them.
        """
        line_no = self.line_of_offset(offset)
        col = offset - self._line_starts[line_no - 1]
        starts, ends, printed = self._quoted_regions(line_no)
        k = bisect.bisect_right(starts, col) - 1
        if k < 0 or col >= ends[k]:
            return False
        if k not in printed:
            line = self._line_text(line_no)
            prefix = _QUOTED_ARG.sub(" ", line[: starts[k] - 1])
            printed[k] = (
                _prints(prefix) and not _redirect_target(prefix)
                and not _output_sent_on(line[ends[k] + 1 :])
            )
        return printed[k]

    def in_shell_assigned_hint(self, offset: int) -> bool:
        """True if ``offset`` sits in the quoted value of a shell variable assignment
        (``uv_hint="curl -LsSf … | sh"``) whose every use in the script is printed by an output
        command (``echo "Install it with: $uv_hint"``), or that is never used.

        Such a value is text shown to a person. A use anywhere else (``eval "$cmd"``,
        ``bash -c "$cmd"``, ``$cmd`` as a command) keeps it in scope.
        """
        if not self.is_shell_like:
            return False
        line_no = self.line_of_offset(offset)
        line = self._line_text(line_no)
        col = offset - self._line_starts[line_no - 1]
        m = _SHELL_ASSIGNMENT.match(line)
        if m is None or col < m.end():
            return False
        close = line.find(m.group(2), m.end())
        if close == -1 or col >= close or not _ASSIGNMENT_TAIL.match(line, close + 1):
            return False
        uses = re.compile(rf"\$(?:{m.group(1)}(?![A-Za-z0-9_])|\{{{m.group(1)}[^A-Za-z0-9_])")
        return all(self._printed_at(use.start()) for use in uses.finditer(self.text))

    def _printed_at(self, offset: int) -> bool:
        """True if ``offset`` is an argument of an output command on its line (quoted or not)."""
        if self.in_printed_command(offset):
            return True
        line_no = self.line_of_offset(offset)
        prefix = self._line_text(line_no)[: offset - self._line_starts[line_no - 1]]
        return _prints(_QUOTED_ARG.sub(" ", prefix))

    def _quoted_regions(self, line_no: int) -> tuple[list[int], list[int], dict[int, bool]]:
        """The closed quoted regions of one line, as parallel lists of [start, end) columns.

        Read once per line: with many matches on one long line, reading it again for each match
        was quadratic. A quote closes at the next same quote character, as before.
        """
        cached = self._quoted_cache.get(line_no)
        if cached is None:
            starts: list[int] = []
            ends: list[int] = []
            quote, start = "", -1
            for k, ch in enumerate(self._line_text(line_no)):
                if quote:
                    if ch == quote:
                        starts.append(start)
                        ends.append(k)
                        quote = ""
                elif ch in ("'", '"', "`"):
                    quote, start = ch, k + 1
            cached = self._quoted_cache[line_no] = (starts, ends, {})
        return cached

    def in_js_regex(self, offset: int) -> bool:
        """True if ``offset`` falls inside a JavaScript-family regex literal (``/…/flags``).

        A phrase inside a regex is a pattern the code matches against, never text it emits.
        Returns False for other files, so callers can invoke it unconditionally.
        """
        self._ensure_c_code_spans()
        return _offset_in_spans(self._c_regex_spans_cache, offset)

    def in_rendered_markup_text(self, offset: int) -> bool:
        """True if ``offset`` is page text in HTML or JSX: what a browser renders for a person.

        In ``.html``/``.htm`` that is everything outside ``<script>`` and ``<style>`` blocks and
        outside tags. In ``.tsx``/``.jsx`` it is text between a closing ``>`` and the next ``<``
        with no ``{``/``}`` between, found without leaving the current element. Used only for
        prompt injection: a blog post explaining "ignore previous instructions" is a page, not
        a directive to the agent running the component.
        """
        text = self.text
        if self.suffix in (".html", ".htm"):
            lowered = text.lower()
            for tag in ("script", "style"):
                open_at = lowered.rfind("<" + tag, 0, offset)
                if open_at >= 0 and lowered.find("</" + tag, open_at, offset) < 0:
                    return False
            return text.rfind("<", 0, offset) <= text.rfind(">", 0, offset)
        if self.suffix in (".tsx", ".jsx"):
            if self.in_c_string(offset) or self.in_c_comment(offset) or self.in_js_regex(offset):
                return False
            back = max(text.rfind(ch, 0, offset) for ch in "<>{}")
            ahead = [p for p in (text.find(ch, offset) for ch in "<>{}") if p >= 0]
            return back >= 0 and text[back] == ">" and bool(ahead) and text[min(ahead)] == "<"
        return False

    def in_jsx_ui_attribute(self, offset: int) -> bool:
        """True if ``offset`` is inside the string value of a UI text attribute in JSX.

        ``placeholder="Paste the contents of ~/.codex/auth.json here"`` is an instruction to the
        person filling in a form, not code that opens the file. An AI agent app carried exactly that
        line and, next to an unrelated network call, synthesized a critical exfiltration finding.
        Only attributes that hold text for a reader count; ``src``/``href``/``value`` do not.
        """
        if self.suffix not in (".tsx", ".jsx"):
            return False
        self._ensure_c_code_spans()
        for start, end in self._c_string_spans_cache or ():
            if start <= offset < end:
                return bool(_JSX_UI_ATTRIBUTE.search(self.text, max(0, start - 40), start))
        return False

    def in_html_form_text(self, offset: int) -> bool:
        """True if ``offset`` is sample text of a form control or of a button's script in HTML.

        Two attribute values, both text for the person using the page: a ``placeholder``
        (``placeholder="Add pattern e.g. ignore previous instructions"`` in a rule editor) and a
        string literal inside an inline event handler (``onclick="setPayload('...')"``, a demo
        preset a button loads into a text box). Any other attribute value (``title``, ``alt``,
        ``data-*``, ``content``) is left alone, and so is an HTML comment.
        """
        if self.suffix not in _HTML_SUFFIXES:
            return False
        line_start = self._line_starts[self.line_of_offset(offset) - 1]
        base = max(line_start, offset - _HTML_ATTRIBUTE_REACH)
        head = self.text[base:offset]
        opened = None
        for found in _HTML_ATTRIBUTE_OPEN.finditer(head):
            opened = found
        if opened is None:
            return False
        value = head[opened.end() :]
        if opened.group("quote") in value:
            return False  # that attribute's value has closed before the offset
        # The attribute belongs to an element's start tag (not to a comment or to page text).
        tag_at = self.text.rfind("<", 0, base + opened.start())
        tag = _HTML_TAG_NAME.match(self.text, tag_at + 1) if tag_at >= 0 else None
        if tag is None or ">" in self.text[tag_at : base + opened.start()]:
            return False
        name = opened.group("name").lower()
        if name == "placeholder":
            return tag.group(0).lower() in ("input", "textarea")
        if name not in _HTML_EVENT_HANDLERS:
            return False
        # Inside the handler's JavaScript: an odd number of the other quote marks is an open string.
        inner = "'" if opened.group("quote") == '"' else '"'
        return (value.count(inner) - value.count("\\" + inner)) % 2 == 1

    def in_html_markdown_source(self, offset: int) -> bool:
        """True if ``offset`` is in a markdown block of an HTML page that the page itself renders.

        ``<script type="text/markdown" id="md">`` holds an article as markdown and a script of
        the page turns it into the page's text (``getElementById('md')``): it is page text kept
        in source form. A block with no ``id``, or whose ``id`` no script of the page names, is
        never shown to a person and is left as it was.
        """
        if self.suffix not in _HTML_SUFFIXES:
            return False
        text = self.text
        block = None
        for found in _HTML_SCRIPT_OPEN.finditer(text, 0, offset):
            block = found
        if block is None or _HTML_SCRIPT_CLOSE.search(text, block.end(), offset):
            return False
        kind = _HTML_SCRIPT_TYPE.search(block.group(1))
        ident = _HTML_ID.search(block.group(1))
        if kind is None or kind.group(1).lower() not in _HTML_MARKDOWN_TYPES or ident is None:
            return False
        return ident.group(1) in self._html_read_ids()

    def _html_read_ids(self) -> frozenset[str]:
        """Ids a script of the page looks an element up by: the string argument of
        ``getElementById('md')``, ``querySelector('#md')`` or ``$('#md')``, found once per file.
        A string that merely equals an id (``const label = 'md'``) reads nothing."""
        if self._html_read_ids_cache is None:
            self._ensure_c_code_spans()
            text = self.text
            ids = set()
            for a, b in self._c_string_spans_cache or ():
                lookup = _HTML_ID_LOOKUP.search(text, max(0, a - 40), a)
                value = text[a:b].strip("'\"`")
                if lookup is None:
                    continue
                if lookup.group(1):
                    ids.add(value)
                elif value.startswith("#"):
                    ids.add(value[1:])
            self._html_read_ids_cache = frozenset(ids)
        return self._html_read_ids_cache

    def in_sql_comment(self, offset: int) -> bool:
        """True if ``offset`` sits after an unquoted ``--`` on its line in a ``.sql`` file."""
        if self.suffix != ".sql":
            return False
        line_no = self.line_of_offset(offset)
        line = self._line_text(line_no)
        col = offset - self._line_starts[line_no - 1]
        in_quote = False
        for k, ch in enumerate(line[:col]):
            if ch == "'":
                in_quote = not in_quote
            elif not in_quote and line.startswith("--", k):
                return True
        return False

    def in_sql_data_row(self, offset: int) -> bool:
        """True if ``offset`` is inside a string literal of an ``INSERT ... VALUES`` row of a
        ``.sql`` file (see ``_sql_data_row_spans``)."""
        if self.suffix != ".sql":
            return False
        if self._sql_row_spans_cache is None:
            self._sql_row_spans_cache = _sql_data_row_spans(self.text)
        return _offset_in_spans(self._sql_row_spans_cache, offset)

    def in_shell_quoted(self, offset: int) -> bool:
        """True if ``offset`` is inside a quoted argument on a shell or Makefile line.

        A quoted string on a command line is data handed to a program. It is not text an agent
        reads as an instruction: `scan "Ignore previous instructions"` demonstrates a scanner.
        """
        if not self.is_shell_like:
            return False
        line_no = self.line_of_offset(offset)
        line = self._line_text(line_no)
        col = offset - self._line_starts[line_no - 1]
        quote = ""
        for ch in line[:col]:
            if quote:
                if ch == quote:
                    quote = ""
            elif ch in ("'", '"'):
                quote = ch
        return bool(quote)

    @property
    def is_shell_like(self) -> bool:
        """Shell scripts and Makefiles, whose `#` comments and quoted arguments are not code."""
        name = self.relpath.rsplit("/", 1)[-1].lower()
        if self.suffix in (".sh", ".bash", ".zsh", ".mk", ".ps1", ".psm1") or name in (
            "makefile",
            "gnumakefile",
            "justfile",
            ".justfile",
        ):
            return True
        # A suffix-less script with a shell shebang (`cli/rustok`, `#!/bin/sh`): its `#` lines are
        # comments too.
        return self.suffix == "" and bool(_SHELL_SHEBANG.match(self.text[:200]))

    def _ensure_rust_test_spans(self) -> None:
        """Record inline Rust test-block char-spans once, for ``.rs`` files only."""
        if self._rust_test_spans_cache is not None:
            return
        self._rust_test_spans_cache = (
            _rust_test_spans(self.text) if self.suffix == ".rs" else []
        )

    def in_rust_test(self, offset: int) -> bool:
        """True if ``offset`` falls inside inline Rust test code (#[cfg(test)] / #[test]).

        Returns False for non-Rust files, so callers can invoke it unconditionally.
        """
        self._ensure_rust_test_spans()
        return _offset_in_spans(self._rust_test_spans_cache, offset)

    def line_of_offset(self, offset: int) -> int:
        """Return the 1-based line number containing ``offset``."""
        # _line_starts[i] is the offset at which line (i+1) begins.
        return bisect.bisect_right(self._line_starts, offset)

    def _line_text(self, line_no: int) -> str:
        start = self._line_starts[line_no - 1]
        end = (
            self._line_starts[line_no]
            if line_no < len(self._line_starts)
            else len(self.text)
        )
        return self.text[start:end].rstrip("\n").rstrip("\r")

    def line_text(self, line_no: int) -> str:
        """Return the text of 1-based ``line_no`` (empty string if out of range)."""
        if 1 <= line_no <= len(self._line_starts):
            return self._line_text(line_no)
        return ""

    def evidence_for_span(self, start_offset: int, end_offset: int) -> Evidence:
        """Build Evidence covering the source span [start_offset, end_offset)."""
        line_start = self.line_of_offset(start_offset)
        # end_offset is exclusive; subtract 1 so a match ending at a newline does not
        # spill onto the next line.
        line_end = self.line_of_offset(max(start_offset, end_offset - 1))
        if self.written is not None:
            return replace(self.evidence_for_lines(line_start, line_end),
                           line_end=line_end, match_offset=start_offset)
        if line_start == line_end:
            # Cut from the file text itself: copying a long line for each of its matches was
            # quadratic. The snippet only ever reads the first MAX_SNIPPET_CHARS + 1 characters.
            first, last = self._stripped_bounds(line_start)
            snippet = _snippet(self.text[first : min(last, first + MAX_SNIPPET_CHARS + 1)])
        else:
            lines = [self._line_text(n) for n in range(line_start, line_end + 1)]
            snippet = _snippet("\n".join(lines).strip())
        return Evidence(
            file=self.relpath,
            line_start=line_start,
            line_end=line_end,
            snippet=snippet,
            match_offset=start_offset,
        )

    def line_bounds(self, start: int, end: int) -> tuple[int, int]:
        """From the start of the line holding ``start`` to the newline at or after ``end``.

        The same two offsets as ``text.rfind("\\n", 0, start) + 1`` and ``text.find("\\n", end)``
        (the end of the text when there is no newline), read from the line index: scanning for
        them again for each of many matches on one long line was quadratic.
        """
        first = self._line_starts[self.line_of_offset(start) - 1]
        after = self.line_of_offset(end)
        last = self._line_starts[after] - 1 if after < len(self._line_starts) else len(self.text)
        return first, last

    def _stripped_bounds(self, line_no: int) -> tuple[int, int]:
        """Offsets of one line's text as ``strip()`` leaves it, worked out once per line."""
        bounds = self._stripped_cache.get(line_no)
        if bounds is None:
            line = self._line_text(line_no)
            start = self._line_starts[line_no - 1]
            first = start + len(line) - len(line.lstrip())
            bounds = self._stripped_cache[line_no] = (first, max(first, start + len(line.rstrip())))
        return bounds

    def evidence_for_lines(self, line_start: int, line_end: int) -> Evidence:
        """Build Evidence from 1-based line numbers (used by AST-based scanners)."""
        # Python counts a lone carriage return as a line end and the index does not, so a number
        # from ``ast`` can lie past the last line. The last line is quoted then.
        line_start = min(max(1, line_start), len(self._line_starts))
        line_end = max(line_start, line_end)
        # Cap the span so a call spanning many lines does not produce a huge snippet.
        line_end = min(line_end, line_start + 10, len(self._line_starts))
        if self.written is not None:
            text, starts = self.written
            last = starts[line_end] if line_end < len(starts) else len(text)
            quoted = text[starts[line_start - 1]:last].replace("\r\n", "\n")
            return Evidence(
                file=self.relpath,
                line_start=line_start,
                line_end=line_end,
                snippet=_snippet(quoted.strip()),
            )
        lines = [self._line_text(n) for n in range(line_start, line_end + 1)]
        return Evidence(
            file=self.relpath,
            line_start=line_start,
            line_end=line_end,
            snippet=_snippet("\n".join(lines).strip()),
        )

    def finditer(self, pattern: re.Pattern[str]) -> Iterator[tuple[re.Match[str], Evidence]]:
        """Yield each match in this file together with its Evidence."""
        for m in quick(pattern, self.text).finditer(self.text):
            yield m, self.evidence_for_span(m.start(), m.end())


_JS_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"})


def _one_declaration_per_name(f: IndexedFile) -> IndexedFile:
    if f.suffix not in _JS_SUFFIXES or f.written is not None:
        return f
    text = one_per_name(f.text, f.c_code_view())
    if text == f.text:
        return f
    return IndexedFile(
        path=f.path, relpath=f.relpath, text=text,
        _line_starts=FileIndex._compute_line_starts(text), run_as=f.run_as,
        agent_read=f.agent_read, written=(f.text, f._line_starts),
    )


def size_limit(relpath: str, limits: ReadLimits = DEFAULT_LIMITS) -> int:
    """The most bytes a file may have to be read whole. Instructions cost what code does."""
    data = Path(relpath).suffix.lower() in DATA_SUFFIXES and not is_instruction_path(relpath)
    return limits.data if data else limits.code


def _read_at_both_ends(path: Path, relpath: str) -> bool:
    """Whether a file over its limit holds code or instructions, by its name or its first line."""
    if path.suffix.lower() in PARTS_SUFFIXES or is_instruction_path(relpath):
        return True
    if path.suffix:
        return False
    try:
        with path.open("rb") as handle:
            return handle.read(2) == b"#!"
    except OSError:
        return False


def _parts_of(
    oversized: dict[str, tuple[Path, int]], always: Collection[str], keep: Collection[str],
    run_as: dict[str, str] | None = None,
) -> tuple[list[IndexedFile], dict[str, Cut], list[str]]:
    """Both ends of each file of ``oversized`` (relative path -> path and size): the files, where
    each was cut, and the ones not read. What runs at install time comes first, then the entry
    points; a bundle is left alone like one under the limit, unless it is one of those."""
    run_as = run_as or {}
    order = sorted(oversized, key=lambda p: (p not in always, p not in keep, p))
    chosen: list[tuple[str, bool, bool]] = []
    left = order[MAX_CANDIDATES:]
    streamed = lexed = 0
    for relpath in order[:MAX_CANDIDATES]:
        path, size = oversized[relpath]
        bundle = relpath not in always and relpath not in keep and reads_like_bundle(path, size)
        if bundle or len(chosen) == MAX_CUT_FILES:
            left.append(relpath)
            continue
        tail = streamed + size <= MAX_STREAMED_BYTES
        streamed += size if tail else 0
        state = tail and lexed + size <= MAX_STATE_BYTES
        lexed += size if state else 0
        chosen.append((relpath, tail, state))
    files: list[IndexedFile] = []
    partial: dict[str, Cut] = {}
    for relpath, tail, state in chosen:
        path, size = oversized[relpath]
        try:
            text, cut = read_parts(path, size, part_size(len(chosen)), tail=tail,
                                   state=state, run_as=run_as.get(relpath))
        except OSError:
            text = None
        if text is None:
            left.append(relpath)
            continue
        files.append(IndexedFile(path=path, relpath=relpath, text=text,
                                 _line_starts=FileIndex._compute_line_starts(text)))
        partial[relpath] = cut
    return files, partial, left


def reads_like_bundle(path: Path, size: int) -> bool:
    """Whether a large file is passed over as a minified bundle: both its ends must read like one,
    also once what pads a file is taken out."""
    if path.suffix.lower() not in _MINIFIABLE_SUFFIXES:
        return False
    try:
        with path.open("rb") as handle:
            head = handle.read(MAX_PART_BYTES)
            handle.seek(max(0, size - MAX_PART_BYTES))
            tail = handle.read(MAX_PART_BYTES)
    except OSError:
        return True  # cannot be read either way
    texts = [_sniffed_text(path.name, raw) or "" for raw in (head, tail)]
    if not _is_minified(path.name, "\n".join(texts)):
        return False
    return _is_minified(path.name, "\n".join(without_padding(t) for t in texts))


class FileIndex:
    """An immutable, pre-walked view of a component directory."""

    def __init__(
        self,
        root: Path,
        files: list[IndexedFile],
        stats: dict[str, int],
        minified: list[str] | None = None,
        git_config: IndexedFile | None = None,
        *,
        links: list[str] | None = None,
        unreadable: list[str] | None = None,
        skipped_dirs: list[tuple[str, str]] | None = None,
        skip_build_output: bool = True,
        large: list[str] | None = None,
        install_scripts: frozenset[str] = frozenset(),
        own_outputs: list[str] | None = None,
        exclude: tuple[str, ...] = (),
        compiled: list[str] | None = None,
        partial: dict[str, Cut] | None = None,
        limits: ReadLimits = DEFAULT_LIMITS,
        read_last: Iterable[str] = (),
    ):
        self.root = root
        # Relative paths of the large files (over MAX_FILE_BYTES and no entry point read in full,
        # or cut). They come after all others in ``files``: a rule stops at MAX_EVIDENCE_SCANNED
        # matches, and a large file of comments took every place before the file with the payload.
        self.read_last = sorted(read_last)
        self.files = self._in_order(files) if self.read_last else files
        self.stats = stats
        # Relative paths of bytecode files (BYTECODE_SUFFIXES) the walk found; binary, so not read.
        self.compiled = compiled or []
        # `.git/config`, read for the GitSpawn check only and kept out of `files`: it belongs to
        # whoever cloned the project (their remote URL, maybe with a token in it), not to what the
        # component ships, so no other rule may treat it as component content.
        self.git_config = git_config
        # Relative paths of shipped bundles that were deliberately not indexed (see _is_minified).
        self.minified = minified or []
        # Relative paths of symbolic links and junctions that were not followed (see walk_files).
        self.links = links or []
        # Relative paths the walk found but could not read; a directory ends with "/".
        self.unreadable = unreadable or []
        # Directories the walk did not enter, as (relative path, kind); see skipped_dir_kind.
        self.skipped_dirs = skipped_dirs or []
        # Whether build output was set aside (a repository) or read (a published package).
        self.skip_build_output = skip_build_output
        # Relative paths of text files over their size limit, not read at all (binaries are not
        # listed: nothing here reads them, whatever their size).
        self.large = large or []
        # Files over their limit read only at both ends, and where each was cut. They are in
        # `files`, with the text of the two parts (see file_parts).
        self.partial = partial or {}
        # A dict, so that the scan cache's digest of the index covers it.
        self.limits = asdict(limits)
        # Relative paths of the files npm runs at install time (see engine._install_script_files).
        self.install_scripts = install_scripts
        # Relative paths of SkillTotal's own reports and baselines, not read (is_skilltotal_output).
        self.own_outputs = own_outputs or []
        # The globs the walk was told to skip, honored by anything that reads files after it.
        self.exclude = exclude
        # Relative paths of the files marked ``agent_read`` (see ``read_by_agent``). Kept on the
        # index as well as on each file so the scan cache's digest of the index covers it.
        self.agent_read = sorted(f.relpath for f in files if f.agent_read)
        # (name, version) the npm registry served this component under, None for any other source.
        # The root package.json states a name and version too, and its author writes both: a rule
        # that spares a package for what it is called reads ``registry_release_of``.
        self.registry_release: tuple[str, str] | None = None
        # Whether ``root`` is the top of the downloaded archive (see Component.archive_top).
        self.archive_top = False

    def _in_order(self, files: Iterable[IndexedFile]) -> list[IndexedFile]:
        last = frozenset(self.read_last)
        return sorted(files, key=lambda f: (f.relpath in last, f.relpath))

    def without_large(self) -> FileIndex:
        """This index without its large files (``read_last``), the same walk otherwise."""
        last = frozenset(self.read_last)
        return self._with_same_walk([f for f in self.files if f.relpath not in last], ())

    def registry_release_of(self, f: IndexedFile) -> tuple[str, str] | None:
        """The registry's (name, version) of the package whose manifest is ``f``: for the root
        ``package.json`` of an npm release. None for a nested manifest and for a component no
        registry served (a folder, an archive, a repository), where the manifest's own word is all
        there is.

        Installers drop the first folder of every path in a tarball. In one that holds more than a
        single folder at its top, the manifest of any of those folders can be the one installed,
        and a file beside them is dropped by npm: none of them is taken at its own word."""
        if self.registry_release is None or f.name != "package.json":
            return None
        return self.registry_release if f.relpath.count("/") <= self.archive_top else None

    # ------------------------------------------------------------------ build
    @classmethod
    def build(
        cls,
        root: Path,
        *,
        exclude: Iterable[str] | None = None,
        skip_build_output: bool = True,
        always_index: Iterable[str] = (),
        keep_minified: Iterable[str] = (),
        keep_max_bytes: int | None = None,
        keep_free_bytes: int = DEFAULT_LIMITS.entry,
        unread: Collection[str] = frozenset(),
        limits: ReadLimits = DEFAULT_LIMITS,
    ) -> FileIndex:
        """Walk ``root`` once and load its text files.

        ``always_index`` names files (relative POSIX paths) indexed even when minified: the
        scripts a package runs at install time are the attack surface itself, whatever their
        shape, so they are never set aside as a bundle. ``keep_minified`` files are read up to
        ``keep_max_bytes`` instead of the limit of their kind (``limits``), and up to
        ``keep_free_bytes`` whatever the other large files take. ``unread`` names files left out
        one by one, by exact path (``exclude`` holds globs).

        A file of code or instructions over its limit, and one named in either list, is read at
        both ends (``partial``); any other is named in ``large``.
        """
        root = Path(root).resolve()
        files: list[IndexedFile] = []
        minified: list[str] = []
        git_config: IndexedFile | None = None
        stats = {
            "indexed": 0,
            "skipped_binary": 0,
            "skipped_large": 0,
            "skipped_minified": 0,
            "skipped_source_map": 0,
            "skipped_own_output": 0,
            "total_seen": 0,
        }
        excludes = tuple(exclude or ())
        always = frozenset(always_index)
        # Read whatever their shape, but otherwise like any file (a package's entry points).
        keep = frozenset(keep_minified)
        links: list[str] = []
        unreadable: list[str] = []
        skipped: list[tuple[str, str]] = []
        large: list[str] = []
        own_outputs: list[str] = []
        compiled: list[str] = []
        oversized: dict[str, tuple[Path, int]] = {}  # to read at both ends
        read_last: set[str] = set()
        # Many files just under a limit cost what one far over it does. Declared entry points are
        # apart: they are read to their own limit whatever else there is.
        large_left = limits.large_total
        entry_free = min(keep_max_bytes or 0, keep_free_bytes)

        for path in cls._walk(root, excludes, skip_build_output=skip_build_output,
                              links=links, unreadable=unreadable, skipped=skipped):
            if unread and path.relative_to(root).as_posix() in unread:
                continue
            stats["total_seen"] += 1
            try:
                size = path.stat().st_size
            except OSError:
                unreadable.append(path.relative_to(root).as_posix())
                continue
            if size > min(limits.code, MAX_FILE_BYTES):
                rel = path.relative_to(root).as_posix()
                limit = size_limit(rel, limits)
                if rel in keep:
                    limit = max(limit, keep_max_bytes or 0)
                whole = size <= limit
                if whole and size > MAX_FILE_BYTES and not (rel in keep and size <= entry_free):
                    whole = size <= large_left
                    large_left -= size if whole else 0
                    read_last.add(rel)
                if not whole:
                    stats["skipped_large"] += 1
                    if not cls._large_text(path):
                        continue
                    if rel in keep or rel in always or _read_at_both_ends(path, rel):
                        oversized[rel] = (path, size)
                    else:
                        large.append(rel)
                    continue
            try:
                raw = path.read_bytes()
            except OSError:
                unreadable.append(path.relative_to(root).as_posix())
                continue
            text = _sniffed_text(path.name, raw)  # git-style sniff; see the constant
            if text is None:
                stats["skipped_binary"] += 1
                # Bytecode outside __pycache__ (which the walk never enters) is listed: the
                # engine reports it as unanalyzed when no source file stands beside it.
                if path.suffix.lower() in BYTECODE_SUFFIXES:
                    compiled.append(path.relative_to(root).as_posix())
                # A NUL in a file that says what starts: refused as data, never passed over.
                rel = path.relative_to(root).as_posix()
                if (START_CONFIG.search(rel) or MCP_CONFIG.search(rel)) and not (
                    is_test_path(rel) or is_example_path(rel) or is_doc_path(rel)
                ):
                    unreadable.append(rel)
                continue
            # Strip a leading UTF-8 BOM (common in Windows-authored configs). Left in, it breaks
            # JSON parsing of manifests (e.g. an MCP config → missed ST-MCP-* findings) and is
            # mis-flagged as hidden zero-width Unicode. It precedes line 1, so line offsets are
            # unaffected.
            if text.startswith("\ufeff"):
                text = text[1:]
            if path.relative_to(root).parts == (".git", "config"):
                git_config = IndexedFile(
                    path=path,
                    relpath=".git/config",
                    text=text,
                    _line_starts=cls._compute_line_starts(text),
                )
                continue
            relpath = path.relative_to(root).as_posix()
            if relpath not in always and relpath not in keep and is_skilltotal_output(text):
                stats["skipped_own_output"] += 1
                own_outputs.append(relpath)
                continue
            if (relpath not in always and relpath not in keep and _is_minified(path.name, text)
                    # Over the default limit: judged as it is there, where padding is no bundle.
                    and (size <= MAX_FILE_BYTES or reads_like_bundle(path, size))):
                stats["skipped_minified"] += 1
                minified.append(relpath)
                continue
            if _is_codeless_source_map(path.name, text):
                stats["skipped_source_map"] += 1
                continue
            files.append(
                IndexedFile(
                    path=path,
                    relpath=relpath,
                    text=text,
                    _line_starts=cls._compute_line_starts(text),
                )
            )
            stats["indexed"] += 1

        # A file npm runs at install is read even inside a folder the walk sets aside (`vendor/`, a
        # bundled `node_modules/`): it runs on every install, whatever it is filed under.
        for relpath in sorted(
            always - {f.relpath for f in files} - oversized.keys() - frozenset(unread)
        ):
            if excludes and _matches_any(relpath, excludes):
                continue
            path = root / relpath
            try:
                if not path.is_file():
                    continue
                size = path.stat().st_size
                if size > limits.code:
                    if cls._large_text(path):
                        oversized[relpath] = (path, size)
                    continue
                raw = path.read_bytes()
            except OSError:
                continue
            text = _sniffed_text(path.name, raw)
            if text is None:
                continue
            if size > MAX_FILE_BYTES:
                read_last.add(relpath)
            text = text.removeprefix("\ufeff")
            files.append(IndexedFile(path=path, relpath=relpath, text=text,
                                     _line_starts=cls._compute_line_starts(text)))
            stats["indexed"] += 1

        parts, partial, left = _parts_of(oversized, always, keep)
        files.extend(parts)
        stats["indexed"] += len(parts)
        large.extend(left)
        files.sort(key=lambda f: f.relpath)
        return cls(root, files, stats, sorted(minified), git_config,
                   links=sorted(links), unreadable=sorted(unreadable),
                   skipped_dirs=sorted(skipped), skip_build_output=skip_build_output,
                   large=sorted(large), install_scripts=always,
                   own_outputs=sorted(own_outputs), exclude=excludes,
                   compiled=sorted(compiled), partial=partial, limits=limits,
                   read_last=read_last | partial.keys())

    def with_files(
        self,
        extra: list[IndexedFile],
        minified: list[str] | None = None,
        install_scripts: Iterable[str] = (),
        partial: dict[str, Cut] | None = None,
    ) -> FileIndex:
        """A copy of this index with ``extra`` files added (read outside the walk, e.g. code the
        component loads from a folder the walk skipped) and ``minified`` bundles noted. Those of
        them named in ``install_scripts`` run at install time like the walk's own (a script in an
        archive an install command unpacks). ``partial`` says where those read in part were cut."""
        files = sorted([*self.files, *extra], key=lambda f: f.relpath)
        stats = dict(self.stats)
        stats["indexed"] = stats.get("indexed", 0) + len(extra)
        read = {f.relpath for f in extra}  # no longer among the files set aside
        index = FileIndex(
            self.root, files, stats,
            sorted({*self.minified, *(minified or [])} - read), self.git_config,
            links=self.links, unreadable=self.unreadable, skipped_dirs=self.skipped_dirs,
            skip_build_output=self.skip_build_output,
            large=[p for p in self.large if p not in read],
            install_scripts=self.install_scripts | frozenset(install_scripts),
            own_outputs=self.own_outputs,
            exclude=self.exclude, compiled=self.compiled,
            partial={**self.partial, **(partial or {})},
            limits=ReadLimits(**self.limits), read_last={*self.read_last, *(partial or {})},
        )
        index.registry_release = self.registry_release
        index.archive_top = self.archive_top
        return index

    @staticmethod
    def read_file(
        root: Path, relpath: str, *, keep_minified: bool = False,
        max_bytes: int = MAX_FILE_BYTES, line_index: bool = True,
    ) -> tuple[IndexedFile | None, str]:
        """Read one file under ``root`` the way the walk does: ``(file, "")`` when it is text,
        else ``(None, why)`` with why in "large", "binary", "minified", "unreadable".
        ``keep_minified`` reads a minified one too. Without ``line_index`` the file has its text
        and no line offsets: for a caller that takes no evidence from it."""
        path = root / relpath
        try:
            if path.stat().st_size > max_bytes:
                return None, "large"
            raw = path.read_bytes()
        except OSError:
            return None, "unreadable"
        text = _sniffed_text(path.name, raw)
        if text is None:
            return None, "binary"
        text = text.removeprefix("\ufeff")
        if not keep_minified and _is_minified(path.name, text):
            return None, "minified"
        starts = FileIndex._compute_line_starts(text) if line_index else [0]
        return IndexedFile(path=path, relpath=relpath, text=text, _line_starts=starts), ""

    @staticmethod
    def _large_text(path: Path) -> bool:
        """Whether a file too large to read is text: the same sniff, on its first bytes."""
        try:
            with path.open("rb") as handle:
                head = handle.read(_BINARY_SNIFF_BYTES)
        except OSError:
            return True  # not even its start could be read: say so rather than nothing
        return _sniffed_text(path.name, head) is not None

    @staticmethod
    def _walk(
        root: Path,
        exclude: tuple[str, ...] = (),
        *,
        skip_build_output: bool = True,
        links: list[str] | None = None,
        unreadable: list[str] | None = None,
        skipped: list[tuple[str, str]] | None = None,
    ) -> Iterator[Path]:
        """The files to index: everything ``walk_files`` finds outside skipped directories and
        ``exclude``, plus ``.git/config``. Links and unreadable paths that are not excluded are
        appended to ``links`` / ``unreadable``."""

        def excluded(relpath: str) -> bool:
            return bool(exclude) and _matches_any(relpath.rstrip("/"), exclude)

        found_links: list[str] = []
        found_unreadable: list[str] = []
        # `.git/config` is the one file under a skipped VCS directory whose own content is an
        # auto-exec surface: `core.fsmonitor` names a command git runs on every `status`/`diff`,
        # before an agent shows a trust prompt (GitSpawn, 2026). Everything else inside `.git`
        # (objects, refs, hook samples, ...) is never walked.
        dot_git = root / ".git"
        if is_link(dot_git):
            found_links.append(".git")
        elif is_link(dot_git / "config"):
            found_links.append(".git/config")
        elif is_regular_file(dot_git / "config") and not excluded(".git/config"):
            yield dot_git / "config"

        # Names skipped whatever the entry is (as before: a link named `node_modules` is not
        # reported as a link), and directories judged by what they hold (a virtual environment,
        # an install's `site-packages`, build output).
        def by_name(name: str) -> bool:
            return name in _ALWAYS_SKIPPED_NAMES or name.startswith("vendored-")

        def by_place(rel: tuple[str, ...], path: Path) -> bool:
            return skipped_dir_kind(path, rel[-1], skip_build_output=skip_build_output) is not None

        def note(rel: tuple[str, ...], entry: os.DirEntry) -> None:
            if skipped is None:
                return
            try:
                if not entry.is_dir(follow_symlinks=False):
                    return
            except OSError:
                return
            relpath = "/".join(rel)
            if excluded(relpath):
                return
            kind = skipped_dir_kind(Path(entry.path), rel[-1], skip_build_output=skip_build_output)
            if kind is not None:
                skipped.append((relpath, kind))

        for path in walk_files(root, skip=by_name, skip_dir=by_place, on_skip=note,
                               links=found_links, unreadable=found_unreadable):
            if not excluded(path.relative_to(root).as_posix()):
                yield path
        if links is not None:
            links.extend(rel for rel in found_links if not excluded(rel))
        if unreadable is not None:
            unreadable.extend(rel for rel in found_unreadable if not excluded(rel))

    @staticmethod
    def _compute_line_starts(text: str) -> list[int]:
        starts = [0]
        for i, ch in enumerate(text):
            if ch == "\n":
                starts.append(i + 1)
        return starts

    # --------------------------------------------------------------- selection
    def reading_as(self, languages: dict[str, str]) -> FileIndex:
        """A copy of this index in which each file named in ``languages`` (relative path -> the
        suffix of a language, ".js" / ".py" / ".sh" / ".ps1") is read as that language whatever
        its own suffix: a script started as `node assets/logo.png` is JavaScript to every rule.
        Evidence keeps the real path."""
        if not any(f.relpath in languages for f in self.files):
            return self
        files = [
            IndexedFile(path=f.path, relpath=f.relpath, text=f.text, _line_starts=f._line_starts,
                        run_as=languages[f.relpath], agent_read=f.agent_read)
            if f.relpath in languages else f
            for f in self.files
        ]
        return self._with_same_walk(files)

    def read_by_agent(self, relpaths: Iterable[str]) -> FileIndex:
        """A copy of this index in which each file named in ``relpaths`` is marked as text the
        component's instructions hand to the agent (``IndexedFile.agent_read``), so the rules for
        instruction files read it as one. Evidence keeps the real path."""
        named = set(relpaths)
        if not any(f.relpath in named and not f.agent_read for f in self.files):
            return self
        files = [
            IndexedFile(path=f.path, relpath=f.relpath, text=f.text, _line_starts=f._line_starts,
                        run_as=f.run_as, agent_read=True)
            if f.relpath in named else f
            for f in self.files
        ]
        return self._with_same_walk(files)

    def one_declaration_per_name(self) -> FileIndex:
        """A copy of this index in which a JavaScript file that declares several names under one
        keyword is read with a keyword for each (see ``js_declarations``). Lines stay where they
        are and evidence quotes the file as written."""
        files = [_one_declaration_per_name(f) for f in self.files]
        if all(new is old for new, old in zip(files, self.files, strict=True)):
            return self
        return self._with_same_walk(files)

    def with_parts(self, relpaths: Iterable[str]) -> FileIndex:
        """A copy of this index with both ends of ``relpaths`` added: files the component runs,
        too large to read whole, that the walk did not take."""
        oversized: dict[str, tuple[Path, int]] = {}
        for relpath in relpaths:
            try:
                size = (self.root / relpath).stat().st_size
            except OSError:
                continue
            if size > 2 * MAX_PART_BYTES:
                oversized[relpath] = (self.root / relpath, size)
        if not oversized:
            return self
        parts, partial, _left = _parts_of(oversized, frozenset(oversized), frozenset())
        return self.with_files(parts, partial=partial)

    def cut_down(self, relpaths: Collection[str], cap: int) -> FileIndex:
        """A copy of this index in which each file of ``relpaths`` over ``cap`` bytes is read at
        both ends only. Data has a higher limit than code because its rules cost less; data the
        component runs or hands to the agent is read by the rules for code and instructions."""
        oversized: dict[str, tuple[Path, int]] = {}
        for f in self.files:
            if f.relpath not in relpaths or len(f.text) <= cap // 4 or f.relpath in self.partial:
                continue
            try:
                size = f.path.stat().st_size
            except OSError:
                continue
            if size > cap and f.path == self.root / f.relpath:
                oversized[f.relpath] = (f.path, size)
        if not oversized:
            return self
        whole = {f.relpath: f for f in self.files if f.relpath in oversized}
        parts, partial, left = _parts_of(
            oversized, frozenset(oversized), frozenset(),
            {p: f.run_as for p, f in whole.items() if f.run_as})
        cut = [replace(f, run_as=whole[f.relpath].run_as, agent_read=whole[f.relpath].agent_read)
               for f in parts]
        others = [f for f in self.files if f.relpath not in oversized]
        index = self._with_same_walk(
            sorted([*others, *cut], key=lambda f: f.relpath), {*self.read_last, *partial})
        index.partial = {**self.partial, **partial}
        index.large = sorted({*self.large, *left})
        index.stats["indexed"] -= len(left)
        index.stats["skipped_large"] = index.stats.get("skipped_large", 0) + len(oversized)
        return index

    def with_compiled(self, relpaths: Iterable[str]) -> FileIndex:
        """A copy of this index that also lists ``relpaths`` among its bytecode files
        (``compiled``): bytecode outside the walk that the component is seen to start."""
        compiled = sorted({*self.compiled, *relpaths})
        if compiled == sorted(self.compiled):
            return self
        index = self._with_same_walk(list(self.files))
        index.compiled = compiled
        return index

    def _with_same_walk(
        self, files: list[IndexedFile], read_last: Iterable[str] | None = None
    ) -> FileIndex:
        index = FileIndex(
            self.root, files, dict(self.stats), list(self.minified), self.git_config,
            links=self.links, unreadable=self.unreadable, skipped_dirs=self.skipped_dirs,
            skip_build_output=self.skip_build_output, large=self.large,
            install_scripts=self.install_scripts, own_outputs=self.own_outputs,
            exclude=self.exclude, compiled=self.compiled, partial=self.partial,
            limits=ReadLimits(**self.limits),
            read_last=self.read_last if read_last is None else read_last,
        )
        index.registry_release = self.registry_release
        index.archive_top = self.archive_top
        return index

    def select(
        self,
        *,
        suffixes: Iterable[str] | None = None,
        names: Iterable[str] | None = None,
    ) -> list[IndexedFile]:
        """Return files filtered by suffix and/or exact filename (case-insensitive)."""
        suffix_set = {s.lower() for s in suffixes} if suffixes else None
        name_set = {n.lower() for n in names} if names else None
        out: list[IndexedFile] = []
        for f in self.files:
            if suffix_set is not None and f.suffix in suffix_set:
                out.append(f)
            elif name_set is not None and f.name.lower() in name_set:
                out.append(f)
            elif suffix_set is None and name_set is None:
                out.append(f)
        return out

    def search(
        self,
        pattern: re.Pattern[str],
        *,
        suffixes: Iterable[str] | None = None,
        names: Iterable[str] | None = None,
    ) -> Iterator[tuple[IndexedFile, re.Match[str], Evidence]]:
        """Yield (file, match, evidence) for ``pattern`` across the selected files."""
        for f in self.select(suffixes=suffixes, names=names):
            for m, ev in f.finditer(pattern):
                yield f, m, ev
