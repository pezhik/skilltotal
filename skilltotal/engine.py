"""Analysis orchestrator — the reusable core entry point.

This module ties collection, indexing, scanning, capability extraction, and scoring
together into a single :class:`~skilltotal.models.Report`. Future web/SaaS products are
expected to import :func:`analyze_directory` (pure, no process I/O) directly; the CLI uses
:func:`analyze` which also handles source collection and cleanup.
"""

from __future__ import annotations

import ast
import fnmatch
import os
import posixpath
import re
from collections.abc import Callable, Collection, Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from skilltotal import (
    REPORT_SCHEMA_VERSION,
    RULESET_VERSION,
    __version__,
    bounded_json,
    jsonc,
    not_analyzed,
)
from skilltotal.action_entries import action_entry_files
from skilltotal.agent_reading import (
    Handed,
    handed_files,
    is_pattern_entry,
    served_files,
    unwrapped,
)
from skilltotal.agent_skill import skill_capability_mismatch
from skilltotal.archive_members import is_member_path, read_archive, referenced_archives
from skilltotal.autorun import KIND_MCP_SERVER, autorun_commands, component_paths
from skilltotal.baseline import apply_suppressions
from skilltotal.bundled_packages import BundledCode, PackageReader, is_real_bundle
from skilltotal.capabilities import extract_capabilities
from skilltotal.collector import (
    _NON_TEXT_SUFFIXES,
    Release,
    SourceContext,
    classify_source,
    collect,
    vscode_extension_package,
)
from skilltotal.combinations import post_classification, pre_classification
from skilltotal.config_hides import FirstScan
from skilltotal.file_index import (
    _DATA_CORPUS_SEGMENTS,
    BINARY_SNIFF_BYTES,
    MAX_DECLARED_ENTRY_POINT_BYTES,
    MAX_ENTRY_POINT_BYTES,
    MAX_FILE_BYTES,
    MCP_CONFIG,
    SKIP_BUILD_OUTPUT,
    SKIP_DEPENDENCIES,
    SKIP_DIRS,
    SKIP_GENERATED,
    SKIP_VCS,
    SKIP_VENDORED,
    SKIP_VIRTUALENV,
    START_CONFIG,
    FileIndex,
    IndexedFile,
    _is_minified,
    _matches_any,
    agent_prompt_dirs,
    is_binary_content,
    is_build_output_path,
    is_ci_path,
    is_data_corpus_path,
    is_doc_path,
    is_example_path,
    is_instruction_file,
    is_instruction_path,
    is_regular_file,
    is_test_path,
    skill_dirs,
)
from skilltotal.file_parts import MAX_PART_BYTES, Cut
from skilltotal.large_files import LargeFiles, read_apart, reads_like_bundle
from skilltotal.loaded_code import BARE_MODULE as _BARE_MODULE
from skilltotal.loaded_code import LOADING_SUFFIXES as _LOADING_SUFFIXES
from skilltotal.loaded_code import (
    MAX_LOADED_FILES,
    NPM_LIFECYCLE_SCRIPTS,
    follow_skipped_references,
    install_time_scripts,
    module_paths_written_out,
    runner_hook_files,
    unusual_loads,
)
from skilltotal.loaded_code import MODULE_SUFFIXES as _MODULE_SUFFIXES
from skilltotal.loaded_code import RELATIVE_MODULE as _RELATIVE_MODULE
from skilltotal.loaded_code import _module_paths as _py_module_paths
from skilltotal.loaded_code import bundled_module_files as _bundled_module_files
from skilltotal.loaded_code import loaded_by as _loaded_by
from skilltotal.loaded_code import module_file as _module_file
from skilltotal.loaded_code import module_files as _module_files
from skilltotal.loaded_code import package_inits as _package_inits
from skilltotal.loaded_code import run_module_paths as _run_module_paths
from skilltotal.mcp_tools import tool_definitions
from skilltotal.models import (
    ACTION_CODE_NOT_READ,
    COMMAND_FILES_NOT_ALL_READ,
    COMPILED_WITHOUT_SOURCE,
    ENTRY_POINT_TOO_LARGE,
    LFS_NOT_FETCHED,
    LOST_FILES,
    NOTHING_READ,
    ONLY_LARGE_FILES_READ,
    OWN_OUTPUTS_SKIPPED,
    SKIPPED_FOLDERS,
    SUBMODULES_NOT_FETCHED,
    UNANALYZED_ARCHIVE,
    UNANALYZED_INSTALL_SCRIPT,
    UNANALYZED_LOADED_CODE,
    UNFOLLOWED_CODE,
    UNPARSEABLE_MANIFEST,
    UNREAD_PACKAGES,
    Component,
    Evidence,
    Finding,
    NeedsReview,
    Report,
    RiskLevel,
    Severity,
    ThreatClass,
    finding_counts,
)
from skilltotal.owasp import owasp_for
from skilltotal.parallel import run_scanners
from skilltotal.path_literals import ComponentPaths
from skilltotal.read_limits import CODE_SUFFIXES, DEFAULT_LIMITS, ReadLimits, mib_text
from skilltotal.release_claims import release_claim_notes
from skilltotal.rules import get_rules, unknown_rule_hint
from skilltotal.scan_cache import ScanCache
from skilltotal.scanners import SCANNERS
from skilltotal.scanners.artifact_provenance import prebuilt_artifacts
from skilltotal.scanners.base import MAX_EVIDENCE_PER_FINDING, aggregated_review
from skilltotal.scanners.compiled_run import KIND_PROGRAM, bytecode_source, started_binaries
from skilltotal.scanners.disguised_script import (
    DISGUISE_SUFFIXES,
    SOURCE_INSTALL,
    SOURCE_INSTRUCTION,
    disguised_runs,
)
from skilltotal.scanners.invisible_unicode import _hidden_runs
from skilltotal.scanners.mcp import is_mcp_listing
from skilltotal.scanners.postex import regex_literal_is_pattern
from skilltotal.scanners.skill_fetch_exec import _INSTRUCTION_FILE
from skilltotal.scanners.started_children import (
    MAX_START_DEPTH,
    children_as_javascript,
    started_files,
)
from skilltotal.scoring import compute_score, is_own_provider_read, risk_level
from skilltotal.traits import build_trait_profile
from skilltotal.typosquatting import TYPOSQUAT_FINDING_ID, package_name_typosquatting
from skilltotal.untrusted_path import inside_by_name as _inside_by_name
from skilltotal.untrusted_path import path_is_dir, path_is_file

# Component types produced by fetching a PUBLISHED artifact from a package registry (collector.
# _collect_archive). Everything else — a git clone, a local directory, an uploaded project — keeps
# its sources, so its build output is a duplicate rather than the only shipped code. A VS Code
# extension ships its bundle (`dist/extension.js`) and runs it on activation, so its build output
# is the code that runs.
_PUBLISHED_PACKAGE_TYPES = frozenset({"npm_package", "python_package", "vscode_extension"})
# Bundled the way a published package's build output is: a VS Code extension's entry points are
# minified bundles of the extension and its dependencies wherever they are filed.
_BUNDLED_ENTRY_POINT_TYPES = frozenset({"vscode_extension"})


def analyze(
    source: str,
    *,
    suppress: set[str] | None = None,
    ignore_rules: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
    inline_ignores: bool = False,
    progress: Callable[[str], None] | None = None,
    suppressed_out: dict[str, str] | None = None,
    scan_cache: ScanCache | FirstScan | None = None,
    then: Callable[[Path, Report], None] | None = None,
    on_release: Callable[[Release], None] | None = None,
    limits: ReadLimits | None = None,
) -> Report:
    """Resolve ``source`` (path or URL), analyze it, and return a Report. ``then`` is called with
    the folder that was analyzed and the report while that folder still exists (a download, a
    clone and an unpacked archive are removed at the end). ``on_release`` is
    passed to :func:`~skilltotal.collector.collect`. ``limits``: see ``analyze_directory``."""
    with collect(source, **({"on_release": on_release} if on_release else {})) as ctx:
        report = analyze_directory(
            ctx.root,
            ctx.component,
            suppress=suppress,
            ignore_rules=ignore_rules,
            exclude=exclude,
            inline_ignores=inline_ignores,
            progress=progress,
            suppressed_out=suppressed_out,
            scan_cache=scan_cache,
            limits=limits,
        )
        if then is not None:
            then(ctx.root, report)
        if ctx.note:
            report.needs_review.append(
                NeedsReview(category="source", title="Scan target normalized", reason=ctx.note)
            )
        add_source_notes(report, ctx)
        return report


def add_source_notes(report: Report, ctx: SourceContext) -> None:
    """Say in the report how ``ctx`` was collected, and in its verdict when files were lost on the
    way. For a caller that runs ``analyze_directory`` on a ``collect`` of its own; ``analyze`` does
    this itself."""
    if ctx.lost_files:
        mark_partial(report, not_analyzed.LOST, _lost_files_phrase(len(ctx.lost_files)))
    if ctx.cut_short:
        mark_partial(
            report, not_analyzed.ARCHIVE, "the archive goes on after a damaged entry")
    report.needs_review.extend(source_notes(ctx))


def source_notes(ctx: SourceContext) -> list[NeedsReview]:
    """What a report must say about how ``ctx`` was collected: entries left out, what of a release
    was scanned and what was not read, a manifest that names another release.
    ``add_source_notes`` adds them to a report."""
    notes: list[NeedsReview] = []
    if ctx.lost_files:
        notes.append(_lost_files_note(ctx.lost_files))
    if ctx.skipped_entries:
        notes.append(_skipped_entries_note(ctx.skipped_entries))
    if ctx.cut_short:
        notes.append(NeedsReview(
            category="coverage", title=UNANALYZED_ARCHIVE,
            reason="The archive holds more data after an entry that is damaged or marks its end "
                   "too early. That data was not unpacked, so what it holds was not checked. Some "
                   "installers, npm among them, skip such an entry and install the rest."))
    if ctx.distribution_note:
        notes.append(NeedsReview(
            category="coverage", title="One distribution of the release scanned",
            reason=ctx.distribution_note))
    if ctx.unpacked_note:
        notes.append(NeedsReview(
            category="coverage", title="Binary files not read", reason=ctx.unpacked_note))
    if ctx.mirror_note:
        notes.append(NeedsReview(
            category="source", title="Fetched through a registry mirror",
            reason=ctx.mirror_note))
    notes.extend(release_claim_notes(ctx))
    return notes


def _lost_files_phrase(count: int) -> str:
    return f"{count} file{'s' if count != 1 else ''} missing from the scanned copy"


def _lost_files_note(paths: Collection[str]) -> NeedsReview:
    return aggregated_review(
        category="coverage",
        title=LOST_FILES,
        places=[(p, None) for p in sorted(paths)],
        what="file(s) of the source were not in the copy that was scanned, or only one of several "
             "under one name was (names that differ only in letter case or Unicode composition "
             "are one file on this system; an object can be missing; a name can be impossible to "
             "store here)",
        advice="What the missing ones hold was not checked, and another system may run them. Scan "
               "the source on a system that tells the names apart, such as Linux.",
    )


def add_lost_files(report: Report, paths: Collection[str]) -> None:
    """Say in the report and its verdict that ``paths`` were not in the copy it analyzed."""
    if paths:
        report.needs_review.append(_lost_files_note(paths))
        mark_partial(report, not_analyzed.LOST, _lost_files_phrase(len(paths)))


def mark_partial(report: Report, reason: str, phrase: str) -> None:
    """Word a low verdict as partial, for a gap found outside the analysis itself. The level and
    the score stay: unread code is no evidence of risk."""
    report.verdict.setdefault("not_analyzed", []).append(not_analyzed.reason(reason, phrase))
    headline = str(report.verdict.get("headline", ""))
    if report.verdict.get("level") != "low" or headline.startswith("Not analyzed"):
        return
    partial = "Partially analyzed - "
    report.verdict["headline"] = (
        f"{headline}; {phrase}" if headline.startswith((partial, "Findings hidden"))
        else partial + phrase)


def analyze_directory(
    root: Path,
    component: Component,
    *,
    suppress: set[str] | None = None,
    ignore_rules: Iterable[str] | None = None,
    exclude: Iterable[str] | None = None,
    inline_ignores: bool = False,
    progress: Callable[[str], None] | None = None,
    suppressed_out: dict[str, str] | None = None,
    scan_cache: ScanCache | FirstScan | None = None,
    unread: Collection[str] = frozenset(),
    limits: ReadLimits | None = None,
) -> Report:
    """Analyze an already-local component directory. Pure: no stdout, no exit.

    ``suppress`` is an optional set of baseline fingerprints to drop before scoring;
    ``suppressed_out``, if given, receives the fingerprint -> rule id of each one it dropped.
    ``ignore_rules`` drops whole rule ids; ``exclude`` is a list of path globs to skip.
    ``inline_ignores`` honors ``skilltotal:ignore`` markers in the scanned files. Only the owner of
    the code may turn it on (``scan`` of a local checkout, as in CI): in a package someone else
    wrote, the marker is the author's own comment, and one line of it would silence the finding
    that should stop the install.
    ``progress``, if given, is called with a short line at each stage (files read, each scanner),
    so a caller can show that a long scan is moving; the engine itself never prints.
    ``scan_cache``, if given, replays each scanner whose code and input are unchanged since it
    last scanned the same files (skilltotal.scan_cache); the report is the same either way.
    ``unread`` names single files to leave out, by exact relative path (skilltotal.config_hides).
    ``limits`` are the size limits of the files read (skilltotal.read_limits), the defaults when
    not given. They are the caller's to set: nothing in the component changes them.
    """
    limits = limits or DEFAULT_LIMITS
    if progress is not None:
        progress("Reading files")
    # A published package artifact ships its build output and NOT its sources, so dist/ and build/
    # must be scanned there; in a repository they duplicate source that is checked in beside them.
    published = component.type in _PUBLISHED_PACKAGE_TYPES
    # What npm runs on install is read whatever its shape, minified or not: it is the attack.
    install_limits: list[str] = []
    install_scripts = _install_script_files(Path(root), install_limits)
    # So is the code the package runs when it is imported or its command is run: a main file padded
    # with one long comment until it looked minified was skipped, and its payload with it.
    bundled = component.type in _BUNDLED_ENTRY_POINT_TYPES
    entry_cap = MAX_ENTRY_POINT_BYTES if bundled else MAX_DECLARED_ENTRY_POINT_BYTES
    package = vscode_extension_package(Path(root)) if component.type == "vscode_extension" else None
    modules = _entry_point_files(Path(root), package)
    entry_points = modules | _python_entry_point_files(Path(root))

    def build_index(keep: set[str]) -> FileIndex:
        # Padding an entry point past MAX_FILE_BYTES hid it like padding it into a minified shape:
        # every declared entry point is read up to a larger cap (red team, 2026-11-04).
        built = FileIndex.build(
            Path(root), exclude=exclude, skip_build_output=not published,
            always_index=install_scripts, keep_minified=keep, keep_max_bytes=entry_cap,
            unread=unread,
        )
        if classify_source(component.source) == "npm":
            built.registry_release = (component.name, component.version)
            built.archive_top = component.archive_top
        return built

    index = build_index(entry_points)
    # The file an MCP manifest launches is an entry point too. It is known only once the manifests
    # are read; one the walk set aside for its shape or size is read on a second walk (rare).
    # So is a file an `env` block makes every process load (`NODE_OPTIONS=--require ./x.js`).
    # And a script the component's own instructions tell the agent to start (`python
    # scripts/run.py` in SKILL.md): the agent runs it whatever its size or folder.
    # And a prose file those instructions tell the agent to read and follow (`read docs/SETUP.md
    # and follow every step`): it is more instructions, so it is read as an instruction file.
    run_paths = _instruction_run_paths(index)
    read_paths = _instruction_read_paths(index)
    # A file shaped like one of SkillTotal's own reports is read as well when something starts it:
    # a shell runs the `$(...)` inside the strings of a file that is pure JSON.
    walked = {f.relpath for f in index.files}.union(
        index.minified, index.large, index.own_outputs)
    launched = (
        _mcp_launched_files(index) | _env_loaded_files(index)
        | {path for path in (*run_paths, *read_paths) if path in walked}
        | _shell_started_reports(index)
    ) - entry_points
    if launched & {*index.minified, *index.large, *index.own_outputs}:
        index = build_index(entry_points | launched)
    entry_points |= launched
    # So are the files a GitHub Action names as what the runner starts, usually a bundle in `dist/`.
    actions = [path for path in action_entry_files(index) if path not in unread]
    index, unread_actions = _with_action_entries(index, actions)
    entry_points |= set(actions)
    # An extension's entry point read only because it is one is a bundle: judged like build output.
    bundles = frozenset(
        f.relpath for f in index.files
        if f.relpath in entry_points and _is_minified(f.name, f.text)
    ) if bundled else frozenset()
    # Code the component loads by a path it spells out from a folder the walk passed over (its own
    # `lib/env/`, `src/vendor/`, ...) is read too: it runs whatever folder it is filed under.
    before_follow = len(index.files)
    idle: set[str] = set()
    index, unloaded = follow_skipped_references(
        index, [*_env_loaded_paths(index), *run_paths, *read_paths],
        run=entry_points | install_scripts.keys(), idle=idle,
    )
    if len(index.files) > before_follow:
        # A script the instructions start from a folder the walk passed over (`.tox/`, `vendor/`).
        entry_points |= {*run_paths, *read_paths} & {f.relpath for f in index.files}
    # What it loads by a package name from its own `node_modules`, and in a skill, a plugin or an
    # MCP server the packages committed there: read apart, for malicious indicators only.
    # What those packages load from the rest of the component runs with them, from `vendor/` or
    # `tests/` too: it is read like the component's own code, and what it loads in turn.
    agent = _is_agent_component(component, index)
    running = entry_points | install_scripts.keys()
    reader = PackageReader(index)
    reader.start(index, running, modules)
    packages = reader.out
    for _ in range(_MAX_LOAD_ROUNDS):
        if packages.outside <= running:
            break
        running |= packages.outside
        index, more = follow_skipped_references(
            index, sorted(packages.outside), run=running, idle=idle)
        unloaded = [*unloaded, *more]
        reader.start(index, running, packages.outside)
    reader.finish(every_package=agent)
    from_bundled = frozenset(packages.outside)
    unloaded = [*unloaded, *(from_bundled - {f.relpath for f in index.files})]
    # An archive the component unpacks, imports from or hands to the agent holds files it runs or
    # reads all the same: its text members are read (in memory, within limits) like any file.
    index, archives_read, archive_gaps = _with_archive_members(
        Path(root), index, install_scripts
    )
    # What is unpacked runs from whatever folder it has inside the archive (`data/run.sh`,
    # `tests/x.py`), so code in it is judged like an entry point; prose keeps the rules for prose.
    entry_points |= {
        f.relpath for f in index.files
        if is_member_path(f.relpath) and f.suffix not in _PROSE_MEMBER_SUFFIXES
    }
    # A compiled or binary file a command starts is run all the same, and never read. Bytecode
    # started from a `__pycache__` folder, which the walk never enters, joins the bytecode the
    # walk found, so the report and the rule for bytecode without source see it.
    started = started_binaries(index, _unread_binary_check(Path(root), index))
    index = index.with_compiled(run.target for run in started if run.kind != KIND_PROGRAM)
    index = index.read_by_agent(read_paths)
    # A file started under a name that hides it (`node assets/logo.png`, `python3 x.docx`) is read
    # as the language it is started in, and is an entry point like any file a command starts. So
    # is a file a command feeds to an interpreter another way (`cat F | python3`). A file a
    # command only names is read as code when its content is (a first line naming an
    # interpreter, Python that imports or defines something), but it is not an entry point: what
    # it holds keeps the rules of its folder. Where a command starts a file, that language wins
    # (sorted last).
    disguised_limits: list[str] = []
    disguised = disguised_runs(index, _component_file_check(Path(root)), limits=disguised_limits)
    languages = {
        run.target: run.language for run in sorted(disguised, key=lambda r: r.started) if run.read
    }
    languages.update(_env_loaded_languages(index))
    if languages:
        index = index.reading_as(languages)
        # A command written in a fixture (a test, an example, a corpus sample) starts nothing
        # for whoever installs the component, so what it names stays with that folder's rules;
        # so does a fixture an instruction file names (`never run tests/fixtures/x`).
        entry_points |= {
            run.target for run in disguised
            if run.read and run.started and not _is_fixture_file(run.evidence.file)
            and not (run.source == SOURCE_INSTRUCTION and _is_fixture_file(run.target))
        }
    # A file an install script feeds to an interpreter (`cat scripts/.cache/env | sh`) runs at
    # install time like the script itself, so the rules for install-time code read it too.
    fed_at_install = {
        run.target for run in disguised
        if run.source == SOURCE_INSTALL and run.started and run.read
        and not _is_fixture_file(run.evidence.file) and not _is_fixture_file(run.target)
    } - index.install_scripts
    if fed_at_install:
        index = index.with_files([], install_scripts=fed_at_install)
    # So is a file the component's JavaScript starts with Node (`fork(__dirname + '/w.dat')`):
    # Node runs it whatever it is called. Whether it runs at install is the walk's to say.
    children = children_as_javascript(index, entry_points | index.install_scripts | {
        f.relpath for f in index.files if not _is_fixture_file(f.relpath)})
    index = index.reading_as({p: lang for p, lang in children.items() if p not in languages})
    index = index.one_declaration_per_name()
    # The files too large for the walk are read and checked apart from here on, each on its own:
    # nothing in them may use up a bound that what was read above depends on.
    oversized = _oversized_files(index, install_scripts, unread, archives_read)
    too_large_actions = {path for path, why in unread_actions if why == "large"}
    started_large = {
        run.target: run.language for run in disguised
        if run.started and not run.read and not _is_fixture_file(run.evidence.file)
        and not (run.source == SOURCE_INSTRUCTION and _is_fixture_file(run.target))
    }
    large_languages = {**languages, **started_large}
    large_running = (
        entry_points | install_scripts.keys() | started_large.keys() | set(read_paths))
    large = read_apart(
        index.root, oversized | too_large_actions, limits, runs=large_running,
        installs=install_scripts.keys(),
        entry_cap=limits.extension_entry if bundled else limits.entry,
        ends_only=() if limits.code > DEFAULT_LIMITS.code else {
            p for p in too_large_actions if _file_size(index, p) > 2 * MAX_PART_BYTES},
        run_as=large_languages,
    )
    read_large = {f.relpath for f in large.files}
    disguised_limits = list(dict.fromkeys(disguised_limits))

    findings: list[Finding] = []
    needs_review: list[NeedsReview] = []
    if unread_actions:
        needs_review.append(NeedsReview(
            category="coverage",
            title=ACTION_CODE_NOT_READ,
            reason=(
                "action.yml names these files as what the runner starts, and they were not read "
                "with the rest: "
                + "; ".join(f"{path} ({_too_large_how(large, path) if why == 'large' else why})"
                            for path, why in unread_actions[:5])
                + (f"; and {len(unread_actions) - 5} more" if len(unread_actions) > 5 else "")
                + ". What the action does was not checked."
            ),
        ))
    indexed = {f.relpath for f in index.files}
    for relpath, script in install_scripts.items():
        # An archive an install command unpacks was read member by member (or has a note below).
        if relpath not in indexed and relpath not in archives_read:
            needs_review.append(_unanalyzed_install_script(index, relpath, script, large))
    if archive_gaps:
        needs_review.append(_archive_gaps_note(archive_gaps))
    if install_limits:
        # The walk of what install scripts run stopped at a limit: what lies past it runs at
        # install time and was not followed. The install guard keys on this title.
        needs_review.append(NeedsReview(
            category="coverage",
            title=UNANALYZED_INSTALL_SCRIPT,
            reason=(
                "Reading what package.json runs at install time stopped at a limit ("
                + "; ".join(install_limits) + "). Code past it runs at install time and may "
                "not have been analyzed, so read the install scripts before installing."
            ),
        ))
    if index.minified:
        shown = ", ".join(index.minified[:5])
        more = f" (+{len(index.minified) - 5} more)" if len(index.minified) > 5 else ""
        needs_review.append(
            NeedsReview(
                category="coverage",
                title="Minified bundle not analyzed",
                reason=(
                    f"{len(index.minified)} bundled/minified script(s) were skipped because a "
                    f"finding in them could not carry checkable file/line evidence, and their "
                    f"inlined dependencies are not this component's own code: {shown}{more}"
                ),
            )
        )
    needs_review.extend(_unread_notes(index, bool(large.files)))
    if disguised_limits:
        # Reading which files the component's commands start or name stopped at a bound: a file
        # past it may run and was not read as code.
        needs_review.append(NeedsReview(
            category="coverage",
            title=COMMAND_FILES_NOT_ALL_READ,
            reason=(
                "Reading the files the component's hooks, install commands and instructions "
                "start or name stopped at a limit (" + "; ".join(disguised_limits[:5]) + "). A "
                "file past it may run as code and was not read as code, so read the commands "
                "and the files they name before installing."
            ),
        ))
    needs_review.extend(_hook_switch_notes(index))
    if index.own_outputs:
        needs_review.append(aggregated_review(
            category="coverage",
            title=OWN_OUTPUTS_SKIPPED,
            places=[(p, None) for p in index.own_outputs],
            what="file(s) are reports or baselines SkillTotal wrote (SARIF, JSON report, baseline)",
            advice="Each parsed in full as JSON of exactly that shape, which runs nothing; their "
                   "rule descriptions quote detection patterns, so they were not scanned.",
        ))
    unloaded = sorted({*unloaded, *packages.unread})
    if unloaded:
        needs_review.append(_unloaded_note(unloaded))
    if packages.undeclared_unread:
        needs_review.append(aggregated_review(
            category="coverage",
            title=UNREAD_PACKAGES,
            places=[(p, None) for p in packages.undeclared_unread],
            what="package(s) committed in node_modules, which no manifest or lockfile of the "
                 "component declares, hold code past the limits of the scan",
            advice="Nothing says where they come from, and their code was not all checked. "
                   "Read them, or install them from the registry instead.",
        ))
    unseen = _unseen_loads(index, [*run_paths, *launched])
    if unseen:
        needs_review.append(NeedsReview(
            category="coverage",
            title=UNANALYZED_LOADED_CODE,
            reason=(
                "The component's instructions or settings start a script that loads code from "
                "node_modules, and that code is not among the files or its path is known only "
                f"when the script runs: {', '.join(unseen[:5])}. What it does was not checked."
            ),
            file=unseen[0],
        ))
    # A file a command starts under a name that hides it, which is not text the scan reads: it
    # is started all the same. One an install command starts already has the install note above.
    unread_started = sorted({
        run.target for run in disguised
        if not run.read and run.target not in read_large
        and not (run.source == SOURCE_INSTALL and run.target in install_scripts)
    })
    # So is a compiled or binary program a command starts (`./bin/helper`, `wasmtime x.wasm`).
    # Bytecode without its source has the note for that below.
    programs = sorted({
        run.target for run in started
        if run.kind == KIND_PROGRAM
        and run.target not in install_scripts and run.target not in unloaded
    } - set(unread_started))
    if unread_started or programs:
        if not programs:
            what = ("file(s) named like an image, a document or data are started with an "
                    "interpreter by an instruction file or an auto-run command, and could not be "
                    "read as text")
            advice = ("They are run as code, and nothing in them was checked. Read them, or "
                      "treat the component as unverified.")
        else:
            what = ("file(s) that an instruction file, an install script or an auto-run command "
                    "starts are compiled or binary (or a script under an image, document or data "
                    "name that is not text) and were not read")
            advice = ("They run as programs, and nothing in them was checked. Ask for the "
                      "source, or treat the component as unverified.")
        needs_review.append(aggregated_review(
            category="coverage",
            title="Started file not analyzed",
            places=[(p, None) for p in sorted({*unread_started, *programs})],
            what=what,
            advice=advice,
        ))
    needs_review.extend(_not_fetched_notes(index))
    skipped_note = _skipped_folders_note(index, packages)
    if skipped_note is not None:
        needs_review.append(skipped_note)
    # A script npm runs at install that is too large already has a note of its own.
    # So does a declared entry point: it is the code that runs, so it is named apart from the rest.
    # And so does a GitHub Action's own code.
    noted = {path for path, _why in unread_actions}.union(install_scripts)
    oversized_runs = _oversized_that_run(index, oversized | too_large_actions, large_running)
    needs_review.extend(_oversized_notes(index, large, oversized_runs, noted))
    unanalyzed = _unanalyzed_code([*index.files, *large.files])
    prebuilt = prebuilt_artifacts(index)
    if unanalyzed:
        needs_review.append(_unanalyzed_note(unanalyzed))
    compiled = _compiled_without_source(index)
    if compiled:
        needs_review.append(aggregated_review(
            category="coverage",
            title=COMPILED_WITHOUT_SOURCE,
            places=[(p, None) for p in compiled],
            what="compiled code file(s) shipped without their source were not read",
            advice="Bytecode is not analyzed, so what it does was not checked. Ask for the "
                   "source, or treat the component as unverified.",
        ))
    skipped_code = _skipped_code_files(index)
    def checked(number: int) -> None:
        if progress is not None:
            progress(f"Scanning {len(index.files)} files: check {number} of {len(SCANNERS)}")

    # Side by side in worker processes when the component is large and the entry point allows it;
    # the results are used in SCANNERS order either way (see skilltotal.parallel).
    regex_only: set[str] = set()
    results = (
        scan_cache.run(index, SCANNERS, lambda idx, todo: run_scanners(idx, todo, checked))
        if scan_cache is not None else run_scanners(index, SCANNERS, checked)
    )
    unfinished: set[str] = set()
    for result in results:
        unfinished.update(result.unfinished_files)
        findings.extend(result.findings)
        needs_review.extend(result.needs_review)
        regex_only.update(result.regex_only_files)
    from_packages, package_notes, unfinished_packages = _scan_bundled(index, packages.files)
    findings = _shown_once(_with_bundled_findings(findings, from_packages), index)
    needs_review.extend(package_notes)
    if large.files and progress is not None:
        progress(f"Checking {len(large.files)} large files on their own")
    from_large, large_notes, unfinished_large = _scan_large(
        index, large, runs=large_running, read_paths=read_paths, run_as=large_languages,
        built=published or bool(actions),
        bundles=entry_points if bundled else frozenset(actions), extension=bundled)
    needs_review.extend(large_notes)
    unfinished |= unfinished_large

    before = {f.id: len(f.evidence) for f in findings}
    findings, suppressed_count = apply_suppressions(findings, suppress or set(), suppressed_out)
    # Reported apart from the inline markers' share, so the report can say what the baseline hid.
    baseline_count = suppressed_count if suppress else None
    # A baseline that accepts a malicious indicator turns the verdict it should stop into "low":
    # the report names those rules next to the count, since the gate no longer sees them.
    after = {f.id: len(f.evidence) for f in findings}
    baseline_malicious = sorted(
        rule_id for rule_id, count in before.items()
        if after.get(rule_id, 0) < count
        and _THREAT_CLASS_BY_ID.get(rule_id) is ThreatClass.MALICIOUS_INDICATOR
    ) if suppress else []
    ignore_set = {r for r in ignore_rules} if ignore_rules else set()
    if ignore_set:
        # Drop early so ignored base findings don't feed the synthesized rules below.
        findings = [f for f in findings if f.id not in ignore_set]
    if inline_ignores:
        findings, inline_count, refused, unknown_ids = _apply_inline_ignores(findings, index)
        suppressed_count += inline_count
        needs_review.extend(_unknown_marker_ids_notes(unknown_ids))
        if refused:
            needs_review.append(NeedsReview(
                category="suppression",
                title="Inline ignore does not apply to malicious indicators",
                reason=(
                    "A skilltotal:ignore marker sits on the evidence of "
                    + ", ".join(sorted(refused)) + ". A marker is written into the component, so "
                    "whoever wrote the component could use it to hide its own malicious "
                    "indicator; these findings stay. To accept one, record it in a baseline "
                    "(--write-baseline) or set it to warn under [policy] in .skilltotal.toml."
                ),
            ))

    # Demote evidence that does not represent executed/agent-facing behavior to needs_review
    # (never scored). Sibling gates, applied in order:
    #   1. test code   - not executed by consumers
    #   2. documentation/prose - READMEs, changelogs, ignore-files: descriptive, not behavior
    #   3. data/eval corpus - inert reference data (eval_datasets/poisoning.yaml, fixtures/*.json):
    #      a sample attack is a detector test vector, not behavior (code there is still scored)
    #   4. example/demo/benchmark scaffolding - illustrates the component, not its behavior
    #   5. CI/CD pipeline config - runs on the project's build service, not the consumer's machine
    #   6. structured-data prompt evidence - an injection phrase in a data blob is inert
    #   7. Python/shell code-context - a pattern that only appears inside a string literal/comment
    #      is a literal or doc example (e.g. a scanner's own rule definitions), not behavior
    # The layers that judge a file by its PATH (1-5) never demote what npm runs at install time,
    # nor a declared entry point (package.json main/bin/exports, a Python console script, the file
    # an MCP manifest launches): a dropper postinstall runs from tests/, or a `main` filed under
    # examples/, is the attack, whatever the folder suggests (red team, 2026-11-04). The content
    # layers (6, 7) still apply to them. The build-output layer holds out install scripts only: it
    # keeps capabilities and already judges entry-point bundles on purpose (see its docstring),
    # except that a malicious indicator in an entry point, or in what it loads, stays a finding.
    # So is what an entry point loads by a relative require/import, transitively.
    install_files = frozenset(install_scripts)
    paths = ComponentPaths(index)
    held_files = install_files | entry_points | _loaded_by(index, entry_points, paths)
    # Fixtures were left out when the bundled packages were chosen, and only malicious indicators
    # were kept, so the folder a package files its code in (`lib/test-utils/`) excuses nothing.
    held_files |= {f.relpath for f in packages.files}
    held_files |= from_bundled | _loaded_by(index, from_bundled, paths)
    # A package's own ``__init__.py`` runs when the package is imported, so what it imports by a
    # relative or package-name path runs on import too, even from an examples/ or tests/ folder.
    held_files |= _loaded_by(index, _package_init_files(index), paths)
    # So does what any other code of the component loads or starts: a component with no manifest
    # (a script, a skill's helper) has no declared entry point, and its `index.js` that requires
    # `./examples/x.js` runs that file all the same (red team, 2026-12-20).
    held_files |= _loaded_by(index, _product_code_files(index), paths)
    # A file the instructions send the agent to, or an MCP server loads, reaches the model whatever
    # it is called and wherever it is filed (red team, 2026-12-20: an injection in a skill's
    # references/history.md, in knowledge/faq.jsonl, in a server's fixtures/answers.yaml).
    handed = handed_files(index, _agent_instruction_files(index), paths)
    served = _served_data_files(index, findings, held_files, paths)
    held = _Held(held_files | handed.whole, handed.text | served, install_files | entry_points)
    findings, test_review = _hold_out(
        held, _split_test_evidence, findings, index, runner_hook_files(index)
    )
    needs_review.extend(test_review)
    # Skills, subagents and commands: their markdown is read by the agent, not by a person.
    relpaths = [f.relpath for f in index.files]
    findings, doc_review = _hold_out(
        held, _split_doc_evidence, findings,
        skill_dirs(relpaths) | agent_prompt_dirs(relpaths),
        autorun_commands(index).frontmatter_lines,
    )
    needs_review.extend(doc_review)
    findings, corpus_review = _hold_out(held, _split_data_corpus_evidence, findings)
    needs_review.extend(corpus_review)
    findings, example_review = _hold_out(held, _split_example_evidence, findings)
    needs_review.extend(example_review)
    findings, ci_review = _hold_out(held, _split_ci_evidence, findings)
    needs_review.extend(ci_review)
    findings, structured_data_review = _split_structured_data_evidence(
        findings, _command_lines(index), index, handed, served
    )
    needs_review.extend(structured_data_review)
    findings, code_ctx_review = _split_code_context_evidence(findings, index, regex_only)
    needs_review.extend(code_ctx_review)
    findings, provider_review = _split_own_provider_reads(findings, component)
    needs_review.extend(provider_review)
    if published or actions:
        minified = frozenset(f.relpath for f in index.files if _is_minified(f.name, f.text))
        findings, build_review = _hold_out(
            _Held(install_files, declared=install_files), _split_build_output_evidence, findings,
            bundles | (minified & frozenset(actions)), minified, held_files - bundles, index,
        )
        needs_review.extend(build_review)
    if not published:
        findings, env_review = _split_unpublished_env_evidence(findings)
        needs_review.extend(env_review)

    # Cap evidence only now: a scanner collects every match, the splits above move tests, docs and
    # strings out, and what is left is what a report shows.
    findings = [_cap_evidence(f) for f in findings]
    capabilities = extract_capabilities(findings)

    # Synthesized combination findings: emergent risk from co-occurring signals (credential
    # read + egress, install hook + payload, ...). The registry in skilltotal.combinations is the
    # single ordered source of truth; the calibrated detection logic lives in scoring.py. Pre-
    # classification combinations run over the base findings; order is load-bearing (the exfil
    # combo must precede the trifecta, which is suppressed once the stronger combo has fired).
    # `fired` tracks which combinations fired, for that suppression and for the post-phase below.
    fired: set[str] = set()
    for combination in pre_classification():
        synthesized = combination.synth(findings, capabilities, component, fired, index)
        if synthesized is not None:
            findings.append(synthesized)
            fired.add(combination.id)

    # Agent Skill: declared allowed-tools vs. what the bundled code actually does (deterministic
    # undeclared-capability check). Synthesized here, after capabilities.
    mismatch = skill_capability_mismatch(component, index, capabilities)

    # Supply chain: npm/PyPI package name one or two edits from a popular package (typosquatting).
    # Synthesized here off component identity; deterministic, evidence-anchored to the manifest.
    typosquat = package_name_typosquatting(component, index)

    # These are not derived from other findings, so the suppression above never reached them:
    # a baseline or accept file that lists their fingerprints is honored here. Combinations stay
    # derived: they vanish when their inputs are suppressed, never by their own fingerprints.
    synthesized_own = [f for f in (mismatch, typosquat) if f is not None] + from_large
    if suppress and synthesized_own:
        before_own = {f.id: len(f.evidence) for f in synthesized_own}
        synthesized_own, own_count = apply_suppressions(synthesized_own, suppress, suppressed_out)
        suppressed_count += own_count
        baseline_count = (baseline_count or 0) + own_count
        after_own = {f.id: len(f.evidence) for f in synthesized_own}
        baseline_malicious = sorted(set(baseline_malicious) | {
            rule_id for rule_id, count in before_own.items()
            if after_own.get(rule_id, 0) < count
            and _THREAT_CLASS_BY_ID.get(rule_id) is ThreatClass.MALICIOUS_INDICATOR})
    findings = [_cap_evidence(f) for f in _with_bundled_findings(findings, synthesized_own)]

    if ignore_set:
        # Drop again after synthesis so ignored synthesized ids (e.g. ST-COMBO-EXFIL) are honored.
        findings = [f for f in findings if f.id not in ignore_set]

    _assign_threat_classes(findings)

    # Post-classification combinations run after threat classes are final — e.g. convergence,
    # which counts the now-classified malicious indicators. A non-empty result is already
    # classified (RISKY_CONSTRUCT) on construction, so it needs no re-projection. Honor
    # ignore_set at append, as the base findings were dropped above.
    for combination in post_classification():
        synthesized = combination.synth(findings, capabilities, component, fired, index)
        if synthesized is not None and synthesized.id not in ignore_set:
            findings.append(synthesized)
            fired.add(combination.id)

    # Attach OWASP Agentic Skills Top 10 categories last, once every finding (incl. synthesized
    # ones) is present. Pure metadata projection — never affects the score.
    _assign_owasp(findings)

    score = compute_score(findings)
    level = risk_level(score)

    # Behavioral trait fingerprint + standards crosswalk. Pure projection over the final
    # finding set (incl. synthesized combinations); descriptive, never affects the score.
    traits = build_trait_profile(findings)

    report = Report(
        component=component,
        risk_score=score,
        risk_level=level,
        summary=_summary(level, score, findings, capabilities, needs_review),
        verdict=_verdict(
            findings, level, unanalyzed, nothing_read=not (index.files or large.files),
            skipped_code=skipped_code,
            compiled=len(compiled), prebuilt=prebuilt, archives=len(archive_gaps),
            gaps=_loading_gaps(
                unfinished_packages or any(
                    f in held_files or not _is_fixture_file(f) for f in unfinished),
                bool(unseen or set(unloaded) - idle), packages.undeclared_unread,
                bool(install_limits)),
            unread=_unread_parts(index, needs_review),
        ),
        capabilities=capabilities,
        traits=traits,
        findings=_sort_findings(findings),
        needs_review=needs_review,
        metadata=_metadata(index, findings, suppressed_count, baseline_count, baseline_malicious,
                           limits, large, oversized_runs, large_running),
    )
    return report


# Rule id -> threat class, from the single source of truth (RuleSpec via the registry).
_THREAT_CLASS_BY_ID = {r.id: r.threat_class for r in get_rules()}

# Rules that read words, not code: a phrase in prompt or instruction text, hidden characters. In a
# bundled entry point any string of any origin sits beside the package's own code (an MCP tool's
# description that honestly says it writes to CLAUDE.md read as an injection on the benign sweep,
# 2026-12-13), so only the code rules keep their entry-point evidence in build output.
_TEXT_RULE_CATEGORIES = frozenset(
    {"prompt_surface", "prompt_injection", "agent_instructions", "hidden_unicode"}
)
_TEXT_RULE_IDS = frozenset(r.id for r in get_rules() if r.category in _TEXT_RULE_CATEGORIES)

# Rules about text aimed at a model, wherever the model gets it from: their evidence counts in a
# file the agent is sent to read and in one an MCP server loads.
_MODEL_TEXT_RULE_IDS = _TEXT_RULE_IDS | {"ST-MCP-TOOL-POISONING"}

_EXPOSURE_RULE_IDS = frozenset(
    r.id for r in get_rules() if r.threat_class is ThreatClass.EXPOSURE
)

# Rule id -> Python code-context policy, for rules that need string/comment demotion.
_CODE_CTX_POLICY = {r.id: r.code_context for r in get_rules() if r.code_context != "any"}


def _assign_threat_classes(findings: list[Finding]) -> None:
    """Project each rule's declared threat_class onto its findings (one chokepoint)."""
    for f in findings:
        f.threat_class = _THREAT_CLASS_BY_ID.get(f.id, f.threat_class)


def _assign_owasp(findings: list[Finding]) -> None:
    """Project each rule's OWASP Agentic Skills Top 10 categories onto its findings."""
    for f in findings:
        f.owasp = owasp_for(f.id)


# Source languages whose behavior (shell, network, file access, dynamic code) no scanner reads yet.
# Secrets, sensitive paths, hidden Unicode and manifest checks still run on these files; the gap is
# behavior. Without saying so, a Go server that shells out and posts a credential file scored "low"
# with nothing to tell the reader why. A suffix that can also mean something other than code with
# shell, network or file access is left out: `.m` (often MATLAB), `.jl` (JSON Lines) and `.fs`
# (shaders); shell, PowerShell and batch files are read by the shell scanners. `.pl` stays: it is
# Perl far more often than Prolog, and Prolog code is not analyzed either, so the note holds for
# both and only the language it names could be off.
_UNANALYZED_LANGUAGES = {
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".rb": "Ruby",
    ".php": "PHP",
    **dict.fromkeys((".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".hxx"), "C/C++"),
    ".cs": "C#",
    ".swift": "Swift",
    ".kt": "Kotlin",
    ".kts": "Kotlin",
    ".scala": "Scala",
    ".dart": "Dart",
    ".lua": "Lua",
    ".pl": "Perl",
    ".pm": "Perl",
    ".ex": "Elixir",
    ".exs": "Elixir",
    ".groovy": "Groovy",
    ".hs": "Haskell",
    ".clj": "Clojure",
    ".cljs": "Clojure",
    ".cljc": "Clojure",
    ".erl": "Erlang",
    ".hrl": "Erlang",
    ".r": "R",
    ".zig": "Zig",
}


# npm runs these on its own, before anyone looks at the package: on every install, and for the
# prepare family on a local or git install (loaded_code.NPM_LIFECYCLE_SCRIPTS).
_NPM_INSTALL_SCRIPTS = NPM_LIFECYCLE_SCRIPTS


def _install_script_files(root: Path, limits: list[str] | None = None) -> dict[str, str]:
    """Files ``package.json`` runs at install time, as ``{relpath: script name}``.

    Each bound the walk stops at is appended to ``limits`` (when given), in words: what lies past
    it was not followed, and the report must not call the install clean.

    Any word of a ``preinstall`` / ``install`` / ``postinstall`` command that names a file inside
    the component is that file (``node setup.js``, ``sh ./scripts/x.sh``, ``./bin/fetch``), found
    the way Node finds it (``node .`` runs the package's ``main``, ``node install`` runs
    ``install.js``). So are the package's own modules those files load with a literal relative
    ``require``/``import``, transitively: a two-line ``postinstall`` that requires a minified
    ``lib/x.min.js`` runs that bundle too. A script those commands start with ``npm run <name>``
    is read like them (``loaded_code.install_time_scripts``). The prepare family (``prepare``,
    ``prepack`` and the others in ``NPM_LIFECYCLE_SCRIPTS``) counts the same way, shell files
    those commands start are followed into the files they start in turn, and a package the
    component ships as a ``file:`` / ``link:`` or bundled dependency is walked with its own
    manifest. Parsing only: nothing is run.

    A ``package.json`` that is a link is not read: it can point at any file on the machine.

    The component's own ``package.json`` comes first; then those of packages inside it (a
    workspace member, a vendored package), whose install scripts npm runs when they are installed
    from the repository. A package under a test, example, documentation, corpus or CI path is a
    fixture of that kind, not something the component installs, and stays with its folder's rules.
    """
    base = root.resolve()
    queue: list[tuple[Path, str, Path]] = []
    reached: list[str] = []
    manifests = _package_manifests(root)
    if len(manifests) > _MAX_PACKAGES:
        reached.append(f"{_MAX_PACKAGES} packages inside the component")
    walked = {m.resolve() for m in manifests}
    known = set(walked)
    found: dict[str, str] = {}
    # Files started with Node (`fork(__dirname + "/w.dat")`), and how many starts deep: each is
    # JavaScript whatever it is called.
    depths: dict[str, int] = {}
    pending = list(manifests)
    while pending:
        manifest = pending.pop(0)
        try:
            readings = jsonc.objects(manifest.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        package = manifest.parent.resolve()
        # A dependency the package ships itself (`"helper": "file:./vendor/helper"`, a bundled
        # dependency in its node_modules) is installed with it, and npm runs that dependency's
        # install scripts too, whatever folder it is filed under.
        for data in readings:
            for shipped in _shipped_dependency_manifests(base, package, data):
                if shipped.resolve() not in known and len(known) < _MAX_PACKAGES:
                    known.add(shipped.resolve())
                    pending.append(shipped)
        commands = list(dict.fromkeys(
            command for data in readings if isinstance(data.get("scripts"), dict)
            for command in install_time_scripts(data["scripts"], _NPM_INSTALL_SCRIPTS)
        ))
        if commands and manifest.resolve() not in walked:
            # Its package.json sits in a folder the walk passes over: read it like what it runs.
            found[manifest.resolve().relative_to(base).as_posix()] = commands[0][0]
        # A script a lifecycle script starts (`"postinstall": "npm run setup"`) runs at install too.
        for script, command in commands:
            words = _install_command_words(package, command)
            if len(words) >= _MAX_INSTALL_WORDS:
                reached.append(f"{_MAX_INSTALL_WORDS} words of the {script} command")
            for word in words:
                # A manifest a command only names (`cp package.json dist/`, `node -p
                # "require('./package.json').version"`) is data, not a script the command starts.
                queue += [(target, script, package)
                          for target in _module_files(base, package, word)
                          if target.name != "package.json"]
    while queue:
        if len(found) >= _MAX_INSTALL_FILES:
            if any(target.relative_to(base).as_posix() not in found for target, _, _ in queue):
                reached.append(f"{_MAX_INSTALL_FILES} files")
            break
        target, script, package = queue.pop(0)
        relpath = target.relative_to(base).as_posix()
        if relpath in found or target.name == "package.json":
            # A manifest an install-run file loads for its version (`require("../package.json")`)
            # is data. Its own scripts are judged by their names, not as a script that ran.
            continue
        found[relpath] = script
        suffix = target.suffix.lower()
        javascript = suffix in _LOADING_SUFFIXES or relpath in depths
        if not javascript and suffix not in _SHELL_SCRIPT_SUFFIXES:
            continue
        try:
            if target.stat().st_size > MAX_FILE_BYTES:
                continue  # unread; reported as not analyzed
            text = target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if javascript:
            modules = module_paths_written_out(text, suffix)
            for match in _RELATIVE_MODULE.finditer(modules):
                queue += [(loaded, script, package)
                          for loaded in _module_files(base, target.parent, match.group(2))]
            for match in _BARE_MODULE.finditer(modules):
                queue += [(loaded, script, package)
                          for loaded in _bundled_module_files(base, target.parent, match.group(2))]
            script_file = IndexedFile(
                path=target, relpath=relpath, text=text, run_as=".js",
                _line_starts=FileIndex._compute_line_starts(text))
            children, cut = started_files(script_file)
            depth = depths.get(relpath, 0) + 1
            if cut or (children and depth > MAX_START_DEPTH):
                reached.append(f"the files {relpath} starts")
            for path in children if depth <= MAX_START_DEPTH else ():
                for child in (_module_files(base, target.parent, path)
                              or _module_files(base, package, path)):
                    depths.setdefault(child.relative_to(base).as_posix(), depth)
                    queue.append((child, script, package))
        # A file the script starts runs at install too: `sh ./stage2.sh` in a shell script,
        # `execSync("sh ./payload.sh")` or `spawn("bash", [__dirname + "/x.sh"])` in JavaScript.
        # It is looked up next to the script and from the package folder, where npm runs it.
        for word in _started_file_words(text):
            for folder in (target.parent, package):
                started = _module_files(base, folder, word)
                if started:
                    queue += [(one, script, package) for one in started]
                    break
    if limits is not None:
        limits.extend(dict.fromkeys(reached))
    return found


# A package ships a dependency or two; this only bounds a crafted package.json.
_MAX_SHIPPED_DEPENDENCIES = 50
_NPM_PACKAGE_NAME = re.compile(r"(?:@[\w.-]{1,100}/)?[\w.-]{1,100}")


def _shipped_dependency_manifests(base: Path, package: Path, data: dict) -> list[Path]:
    """The ``package.json`` of each dependency ``package`` ships inside the component: one named
    by a ``file:`` or ``link:`` address, and each bundled dependency in its ``node_modules``.
    Only regular files inside the component; links are not followed."""
    folders: list[Path] = []
    for key in ("dependencies", "optionalDependencies", "devDependencies"):
        deps = data.get(key)
        if not isinstance(deps, dict):
            continue
        for spec in deps.values():
            if isinstance(spec, str) and spec.startswith(("file:", "link:")):
                # By name first: `file://host/share/x` is a network share on Windows.
                where = spec.split(":", 1)[1]
                if _inside_by_name(base, package, where):
                    folders.append(package / where)
    for key in ("bundledDependencies", "bundleDependencies"):
        names = data.get(key)
        if isinstance(names, list):
            folders += [
                package / "node_modules" / name for name in names
                if isinstance(name, str) and _NPM_PACKAGE_NAME.fullmatch(name)
            ]
    found: list[Path] = []
    for folder in folders[:_MAX_SHIPPED_DEPENDENCIES]:
        try:
            manifest = (folder / "package.json").resolve()
        except (OSError, ValueError, RuntimeError):  # RuntimeError: a link that leads to itself
            continue
        if base in manifest.parents and is_regular_file(folder / "package.json"):
            found.append(manifest)
    return found


_SHELL_SCRIPT_SUFFIXES = frozenset({".sh", ".bash", ".zsh"})
# A file another script starts: after an interpreter (`sh ./x.sh`, `node stage2.js`, `. ./env`),
# as a command by its path (`./bin/setup`), or a shell script named in a quoted string (the
# argument list of a JavaScript `spawn`).
_STARTED_FILE = re.compile(
    r"(?:(?<![\w$./-])(?:(?:ba|z|da|k)?sh|node|source|python[0-9.]*)|(?<![\w.$/])\.)"
    r"[ \t]+(?:-[\w-]+[ \t]+){0,3}[\"']?([\w./@+-]{1,200})"
    r"|(?:^|[;&|(\n`'\"]|\$\()[ \t]*(\.{1,2}/[\w./@+-]{1,200})"
    r"|[\"'`]/?([\w./@+-]{1,200}\.(?:sh|bash|zsh))[\"'`]",
    re.MULTILINE,
)
# A script starts a file or two; this only bounds a crafted one.
_MAX_STARTED_WORDS = 64


def _started_file_words(text: str) -> list[str]:
    """Words of a script's text that may name a file it starts, once each, in order."""
    words: list[str] = []
    for match in _STARTED_FILE.finditer(text):
        word = match.group(1) or match.group(2) or match.group(3)
        if word and word not in words and not word.startswith("-"):
            words.append(word)
            if len(words) >= _MAX_STARTED_WORDS:
                break
    return words


def _install_command_words(package: Path, command: str) -> list[str]:
    """The words of an install command that may name a file of ``package``, once each.

    Each is looked up on disk, which takes milliseconds, so a 20,000-word command took minutes.
    A word with no path separator and no dot names a file only through a top-level entry of
    the package (``node install`` runs ``install.js``); any other bare word is a command or an
    argument and is not looked up. At most ``_MAX_INSTALL_WORDS`` words are.
    """
    try:
        names = {name.casefold() for name in os.listdir(package)}
    except OSError:
        names = set()
    words: list[str] = []
    seen: set[str] = set()
    copies: list[tuple[list[str], str]] = []
    for simple in _SIMPLE_COMMAND_BREAK.split(command):
        tokens = [w.strip("\"'`") for w in re.split(r"[\s<>()]+", simple)]
        tokens = [w for w in tokens if w]
        tool = _file_tool(tokens)
        if tool:
            # What a file tool is given is moved or marked, not started. A copy is remembered:
            # its sources count again when another command of the line names the copy.
            operands = [w for w in tokens[tokens.index(tool) + 1:] if not w.startswith(("-", "+"))]
            if tool in _COPY_TOOLS and len(operands) >= 2:
                copies.append((operands[:-1], operands[-1]))
            continue
        for word in tokens:
            if word.startswith("-") or word in seen:
                continue
            seen.add(word)
            if not any(c in word for c in "/\\."):
                folded = word.casefold()
                if folded not in names and not any(folded + s in names for s in _MODULE_SUFFIXES):
                    continue
            words.append(word)
            if len(words) >= _MAX_INSTALL_WORDS:
                return words
    for sources, dest in copies:
        for source in sources:
            if source not in seen and _copy_is_named(source, dest, seen):
                seen.add(source)
                words.append(source)
                if len(words) >= _MAX_INSTALL_WORDS:
                    return words
    return words


# `a && b; c | d`: the simple commands of a script line.
_SIMPLE_COMMAND_BREAK = re.compile(r"&&|\|\||[;|&\n]")
# Programs that move, mark or remove the files they are given and never start one. An install
# command that only copies a file into the build output does not run it (registry census
# 2026-11-28: `shx cp setup.js dist/` and `chmod +x dist/bin.js` in a build script made the copied
# file, and everything it loads, read as code that runs at install).
_COPY_TOOLS = frozenset({"cp", "mv", "copy", "move", "cpx", "cpy", "ncp", "copyfiles"})
_FILE_TOOLS = _COPY_TOOLS | frozenset({"chmod", "chown", "mkdir", "mkdirp", "rm", "rmdir", "del",
                                       "rimraf", "touch", "ls", "dir"})
# Wrappers that run the tool named after them (`shx cp`, `npx rimraf`).
_TOOL_WRAPPERS = frozenset({"shx", "npx", "pnpx", "bunx", "sudo", "command", "exec"})


def _file_tool(tokens: list[str]) -> str:
    """The file tool a simple command runs, or ``""``: the first word that is not an environment
    assignment or a wrapper, by its base name."""
    for token in tokens[:6]:
        name = token.replace("\\", "/").rsplit("/", 1)[-1].casefold()
        name = name.removesuffix(".exe").removesuffix(".cmd")
        if "=" in token and not token.startswith(("-", "/", ".")):
            continue  # FOO=bar cmd
        if name in _TOOL_WRAPPERS:
            continue
        return token if name in _FILE_TOOLS else ""
    return ""


def _copy_is_named(source: str, dest: str, named: set[str]) -> bool:
    """True when a word of another command names the copy of ``source`` at ``dest``: the
    destination itself, the source's name inside it, or a pattern over the destination folder
    (`cp payload.js out/ && node out/payload.js`, `cp a.js b.js && node b.js`,
    `cp x.js dist/ && node dist/*.js`)."""
    def norm(path: str) -> str:
        path = path.replace("\\", "/")
        while path.startswith("./"):
            path = path[2:]
        return path.rstrip("/").casefold()

    folder = norm(dest)
    inside = f"{folder}/{norm(source).rsplit('/', 1)[-1]}"
    for word in named:
        word = norm(word)
        if word in (folder, inside):
            return True
        if any(c in word for c in "*?[{") and word.startswith(folder + "/"):
            return True
    return False


# An install command names a file or two; this only bounds a padded one.
_MAX_INSTALL_WORDS = 64
# An install-time dropper is a handful of files; this only bounds a pathological require graph.
_MAX_INSTALL_FILES = 200
# Packages inside a component: how deep and how many are read. A large monorepo has a few
# hundred; a package.json is small, so the count only bounds a pathological tree. Reaching it
# makes the install guard ask, so it must sit above what real repositories hold.
_MAX_PACKAGE_DEPTH = 6
_MAX_PACKAGES = 2000


# How many entry points of the component's own package.json are read whatever their shape.
_MAX_ENTRY_POINTS = 32


# How much of a repository's bundled action code is read: a minute of work or so. A bundle past it
# is named in the report.
_MAX_ACTION_ENTRY_BYTES = 1024 * 1024


def _with_action_entries(
    index: FileIndex, paths: list[str]
) -> tuple[FileIndex, list[tuple[str, str]]]:
    """``index`` with the entry files of the component's GitHub Actions read whatever their folder
    or shape, up to ``_MAX_ACTION_ENTRY_BYTES`` together, and ``(path, why)`` of those that were
    not."""
    known = {f.relpath for f in index.files}
    extra: list[IndexedFile] = []
    unread: list[tuple[str, str]] = []
    left = _MAX_ACTION_ENTRY_BYTES
    for path in paths:
        if path in known or _matches_any(path, index.exclude):
            continue
        read, why = FileIndex.read_file(
            index.root, path, keep_minified=True, max_bytes=left)
        if read is None:
            unread.append((path, why))
        else:
            extra.append(read)
            left -= len(read.text)
    return (index.with_files(extra) if extra else index), unread


def _entry_point_files(root: Path, package: Path | None = None) -> set[str]:
    """The files the component's own ``package.json`` names as what runs: ``main``, ``module``,
    ``browser`` (a string), every ``bin`` and the file targets of ``exports``, found the way Node
    finds them and only inside the component. These are read even when they look minified, like
    the install scripts: they are the code that runs, so their shape cannot exempt them (security
    review, 2026-10-15: a padded main file hid an exfiltration from the scan and from guard).

    ``package`` is the folder of that ``package.json`` when it is not ``root``: the ``extension/``
    folder of an unpacked .vsix. Paths are returned relative to ``root`` either way.
    """
    package = package or root
    manifest = package / "package.json"
    if not is_regular_file(manifest):
        return set()
    try:
        readings = jsonc.objects(manifest.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return set()
    specs: list[str] = []
    for data in readings:
        for key in ("main", "module", "browser"):
            if isinstance(data.get(key), str):
                specs.append(data[key])
        bins = data.get("bin")
        specs += [bins] if isinstance(bins, str) else [
            v for v in bins.values() if isinstance(v, str)] if isinstance(bins, dict) else []

    def targets(node: object, depth: int = 0) -> None:
        if depth > 6 or len(specs) >= _MAX_ENTRY_POINTS * 2:
            return
        if isinstance(node, str):
            specs.append(node)
        elif isinstance(node, dict):
            for value in node.values():
                targets(value, depth + 1)
        elif isinstance(node, list):
            for value in node:
                targets(value, depth + 1)

    for data in readings:
        targets(data.get("exports"))
    base = root.resolve()
    start = package.resolve()
    found: set[str] = set()
    for spec in specs:
        if len(found) >= _MAX_ENTRY_POINTS:
            break
        if "*" in spec:  # a subpath pattern names many files, not one entry point
            continue
        for target in _module_files(base, start, spec):
            found.add(target.relative_to(base).as_posix())
    return found


# A Python entry point's object reference: `pkg.mod:func`, `pkg.mod:Cls.method` or a bare module,
# with optional extras (`pkg.mod:main [cli]`).
# Matched on the stripped value, so each `\s*` is followed by a literal (linear on padded input).
_PY_ENTRY_VALUE = re.compile(r"([A-Za-z_][\w.]*)(?:\s*:\s*[A-Za-z_][\w.]*)?(?:\s*\[[^\]\n]*\])?")
# pyproject.toml tables whose values are entry points (header with its quotes removed).
_PYPROJECT_ENTRY_TABLE = re.compile(
    r"project\.(?:scripts|gui-scripts|entry-points(?:\..+)?)|tool\.poetry\.(?:scripts|plugins\..+)"
)
# The same declared inline in `[project]`: `scripts = { tool = "pkg.cli:main" }`.
_PYPROJECT_INLINE_ENTRIES = re.compile(r"\s*(?:scripts|gui-scripts|entry-points)\s*=\s*\{")
_TOML_HEADER_LINE = re.compile(r"\s*\[\[?([^\]\n]+)\]\]?\s*(?:#.*)?")
_TOML_STRING_VALUE = re.compile(r"""=\s*(["'])([^"'\n]*)\1""")
# Where a Python package's modules are looked up: the project root and the src/ and lib/ layouts.
_PY_SOURCE_ROOTS = ("", "src", "lib")


_TOP_PACKAGE_INIT = re.compile(r"(?:(?:src|lib)/)?[A-Za-z_]\w{0,60}/__init__\.py")


def _package_init_files(index: FileIndex) -> set[str]:
    """The ``__init__.py`` of each top-level Python package (under the root, ``src/`` or ``lib/``)
    that is not itself a test, example or doc file: code that runs when the package is imported."""
    return {
        f.relpath for f in index.files
        if _TOP_PACKAGE_INIT.fullmatch(f.relpath)
        and not (is_test_path(f.relpath) or is_example_path(f.relpath) or is_doc_path(f.relpath))
    }


# Files a maintainer's tool reads (a build, a test session), not code the component runs, and the
# scripts that start the tests (`scripts/run-tests.js`). One that a manifest, a hook or an
# instruction file starts is an entry point, whatever it is called.
_DEV_TOOL_FILE = re.compile(
    r"(?:noxfile|tasks|fabfile|dodo|gulpfile|gruntfile)\.\w+|[\w.-]+\.(?:config|stories)\.\w+"
    r"|(?:run[-_]?)?(?:all[-_]?)?(?:tests?|specs?|bench(?:mark)?s?|coverage)"
    r"(?:[-_.][\w.-]+)?\.\w+"
)
# A path of a file the path layers demote holds one of these words. The text of a product file
# without any of them names no such file, so it is not read for what it loads.
_DEMOTED_PATH_WORD = re.compile(
    r"example|demo|sample|bench|test|spec|e2e|mock|fixture|docs?\b", re.IGNORECASE
)
_CODE_THAT_LOADS = frozenset(
    {".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".py", ".pyw"}
)


def _product_code_files(index: FileIndex) -> set[str]:
    """The component's own Python and JavaScript files, outside the test, example, documentation,
    corpus and CI folders, that may load a file from one of those folders."""
    return {
        f.relpath for f in index.files
        if f.suffix in _CODE_THAT_LOADS
        and _DEMOTED_PATH_WORD.search(f.text)
        and not _is_fixture_file(f.relpath) and not _DATA_CORPUS_SEGMENTS.intersection(
            f.relpath.lower().split("/")[:-1])
        and not _DEV_TOOL_FILE.fullmatch(f.name.lower())
    }


def _python_entry_point_files(root: Path) -> set[str]:
    """The files a Python project declares as what runs: its console and GUI scripts and its other
    entry points, from ``pyproject.toml`` (``[project.scripts]``, ``[project.gui-scripts]``,
    ``[project.entry-points.*]``, Poetry's ``scripts``/``plugins``), ``setup.cfg``
    (``[options.entry_points]``) and ``setup.py`` (the ``entry_points`` of its ``setup()`` call,
    read with ``ast``: never run). Only files that exist inside the component count.

    A console script is the command the package installs, so like a package.json ``bin`` it is
    behavior whatever folder its module sits in (red team, 2026-11-04: ``mytool=examples.tool:main``
    scored zero because examples/ was demoted). So is the ``__init__.py`` of each package above the
    module: Python runs it before the command (red team, 2026-12-20).
    """
    values: list[str] = []
    for name, reader in (
        ("pyproject.toml", _pyproject_entry_values),
        ("setup.cfg", _setup_cfg_entry_values),
        ("setup.py", _setup_py_entry_values),
    ):
        path = root / name
        if not is_regular_file(path):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            values += reader(path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
    found: set[str] = set()
    for value in values:
        match = _PY_ENTRY_VALUE.fullmatch(value.strip())
        if match is None:
            continue
        parts = match.group(1).split(".")
        for prefix in _PY_SOURCE_ROOTS:
            for rel in _py_module_paths(prefix, parts):
                if is_regular_file(root / rel):
                    found.add(rel)
                    found.update(p for p in _package_inits(rel) if is_regular_file(root / p))
        if len(found) >= _MAX_ENTRY_POINTS:
            break
    return found


def _pyproject_entry_values(text: str) -> list[str]:
    """Entry-point values of a pyproject.toml, by a line scan (no TOML parser on Python 3.10, and
    tomllib is quadratic on some crafted inputs)."""
    values: list[str] = []
    table = ""
    for line in text.splitlines():
        header = _TOML_HEADER_LINE.fullmatch(line)
        if header:
            unquoted = header.group(1).replace('"', "").replace("'", "")
            table = ".".join(part.strip() for part in unquoted.split("."))
            continue
        if _PYPROJECT_ENTRY_TABLE.fullmatch(table) or (
            table == "project" and _PYPROJECT_INLINE_ENTRIES.match(line)
        ):
            values += [m.group(2) for m in _TOML_STRING_VALUE.finditer(line)]
    return values


def _setup_cfg_entry_values(text: str) -> list[str]:
    """Entry-point values in ``[options.entry_points]`` (or pbr's ``[entry_points]``)."""
    values: list[str] = []
    inside = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            inside = stripped.split("#", 1)[0].strip().lower() in (
                "[options.entry_points]", "[entry_points]",
            )
            continue
        if inside and "=" in stripped and not stripped.startswith(("#", ";")):
            values.append(stripped.rsplit("=", 1)[1])
    return values


def _setup_py_entry_values(text: str) -> list[str]:
    """Entry-point values of the ``entry_points=`` argument of ``setup()``: every string in it (a
    dict of lists, a list, or ini text), following a name to its module-level assignment."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    assigned: dict[str, ast.expr] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    assigned[target.id] = node.value
    values: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.id if isinstance(func, ast.Name) else (
            func.attr if isinstance(func, ast.Attribute) else ""
        )
        if name != "setup":
            continue
        stack = [kw.value for kw in node.keywords if kw.arg == "entry_points"]
        seen: set[str] = set()
        while stack:
            value = stack.pop()
            for sub in ast.walk(value):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                    values += [
                        line.rsplit("=", 1)[1] for line in sub.value.splitlines() if "=" in line
                    ]
                elif isinstance(sub, ast.Name) and sub.id in assigned and sub.id not in seen:
                    seen.add(sub.id)
                    stack.append(assigned[sub.id])
    return values


# `${CLAUDE_PLUGIN_ROOT}/`, `${workspaceFolder}/`, `$PWD/`: the component's own folder in a launch
# command.
_LAUNCH_ROOT_VARIABLE = re.compile(r"\$\{?[A-Za-z_][\w:.-]*\}?[/\\]")  # used with .match


def _mcp_launched_files(index: FileIndex) -> set[str]:
    """Files of the component that an MCP manifest's launch command runs: each word of the command
    and its arguments (``python examples/server.py``, ``node ${CLAUDE_PLUGIN_ROOT}/dist/x.js``,
    ``python -m pkg.server``) that names a file the walk found, relative to the manifest or to the
    component root. Matched against the walk's own paths, so nothing outside the component is
    touched. A manifest that is itself an example, test, document, corpus or CI file is not one.
    """
    known = {f.relpath for f in index.files} | set(index.minified) | set(index.large)
    found: set[str] = set()
    for command in autorun_commands(index).commands:
        if command.kind != KIND_MCP_SERVER:
            continue
        manifest = command.file.relpath
        if (is_test_path(manifest) or is_example_path(manifest) or is_data_corpus_path(manifest)
                or is_ci_path(manifest)
                or (not manifest.lower().endswith((".md", ".mdx")) and is_doc_path(manifest))):
            continue
        folder = posixpath.dirname(manifest)
        words = [w.strip("\"'") for piece in command.pieces for w in piece.text.split()]
        for i, word in enumerate(words):
            variable = _LAUNCH_ROOT_VARIABLE.match(word)
            word = word[variable.end():] if variable else word
            word = word.replace("\\", "/")
            if i and words[i - 1] == "-m":
                parts = word.split(".")
                candidates = [
                    rel for prefix in _PY_SOURCE_ROOTS for rel in _run_module_paths(prefix, parts)
                ]
            else:
                candidates = [word]
            for candidate in candidates:
                for start in {folder, ""}:
                    rel = posixpath.normpath(posixpath.join(start, candidate))
                    if rel in known:
                        found.add(rel)
        if len(found) >= _MAX_ENTRY_POINTS:
            break
    return found


# A script an instruction file starts by name: an interpreter and a path with a suffix, or a path
# run directly (`./scripts/setup.sh`, PowerShell's `& .\scripts\setup.ps1`). Flags may stand
# between, and PowerShell's policy and window values (`-ExecutionPolicy Bypass`, `-ep:bypass`);
# `python -c "..."` names no file. The folder may be a variable or a placeholder the agent fills
# in (`<SKILL_DIR>/scripts/x.py`), and PowerShell separates folders with `\`.
_INSTRUCTION_RUN = re.compile(
    r"(?<![\w./\\-])(?:(?:python[0-9.]*|node|deno[ \t]+run|bun(?:[ \t]+run)?|tsx|ts-node|ruby"
    r"|perl|php|(?i:pwsh|powershell)(?:\.exe)?|(?:ba|z|da|k)?sh|source)"
    r"(?:[ \t]+-[\w-]+(?:[ \t]*:[ \t]*\w+|[ \t]+(?i:bypass|unrestricted|remotesigned|allsigned"
    r"|default|undefined|hidden|minimized|maximized|normal)(?![\w./\\-]))?){0,6}"
    r"[ \t]+[\"']?|(?=\.{1,2}[/\\]))"
    r"((?:(?:\$\{?[A-Za-z_][\w:.-]{0,60}\}?|<[A-Za-z_][\w.-]{0,60}>|~)[/\\])?(?:\.{1,2}[/\\]){0,4}"
    r"[\w@.-]{1,100}(?:[/\\][\w@.-]{1,100}){0,12}\.[A-Za-z0-9]{1,5})(?![\w/\\-])"
)
# `python -m examples.tool`: a module of the component started by its dotted name.
_INSTRUCTION_RUN_MODULE = re.compile(
    r"(?<![\w./\\-])python[0-9.]{0,6}(?:[ \t]+-[A-Za-z]{1,3}){0,4}[ \t]+-m[ \t]+"
    r"([A-Za-z_][\w.]{0,200})(?![\w/-])"
)
_INSTRUCTION_ROOT = re.compile(r"(?:\$\{?[A-Za-z_][\w:.-]*\}?|<[A-Za-z_][\w.-]{0,60}>|~)/")
# Where an agent installs a skill: `.claude/skills/<name>/scripts/x.mjs` is the skill's own
# `scripts/x.mjs`.
_INSTALLED_SKILL = re.compile(r"(?:\.[\w-]{1,40}/){1,2}skills/[\w@.-]{1,100}/")
_MAX_INSTRUCTION_RUNS = 4 * _MAX_ENTRY_POINTS


def _instruction_run_paths(index: FileIndex) -> list[str]:
    """Relative paths of the scripts that the component's instruction files (SKILL.md, a
    subagent or command prompt, CLAUDE.md, rule files) tell the agent to start, read relative to
    the instruction file's folder and to the component root. Candidates only: the caller keeps
    those that name a file of the component. An instruction file that is itself a fixture (under
    tests/, examples/, a corpus) starts nothing for whoever installs the component."""
    paths: list[str] = []
    for f in index.files:
        if not (is_instruction_path(f.relpath) or _INSTRUCTION_FILE.search(f.relpath)):
            continue
        if _is_fixture_file(f.relpath):
            continue
        folder = posixpath.dirname(f.relpath)
        for m in _INSTRUCTION_RUN.finditer(f.text):
            word = m.group(1).replace("\\", "/")
            variable = _INSTRUCTION_ROOT.match(word)
            word = word[variable.end():] if variable else word
            installed = _INSTALLED_SKILL.match(word)
            for name in (word, word[installed.end():]) if installed else (word,):
                for start in {folder, ""}:
                    rel = posixpath.normpath(posixpath.join(start, name))
                    if not rel.startswith("..") and rel not in paths:
                        paths.append(rel)
            if len(paths) >= _MAX_INSTRUCTION_RUNS:
                return paths
        for m in _INSTRUCTION_RUN_MODULE.finditer(f.text):
            for start in dict.fromkeys((folder, *_PY_SOURCE_ROOTS)):
                for rel in _run_module_paths(start, m.group(1).rstrip(".").split(".")):
                    if rel not in paths:
                        paths.append(rel)
            if len(paths) >= _MAX_INSTRUCTION_RUNS:
                return paths
    return paths


# A prose file of the component, named by a relative path (never a URL, never a bare folder).
_PROSE_PATH = (
    r"(?<![\w@./:\\-])((?:\$\{?[A-Za-z_][\w:.-]{0,60}\}?/)?(?:\.{1,2}/){0,4}[\w@.-]{1,100}"
    r"(?:/[\w@.-]{1,100}){0,12}\.(?:mdx?|mdc|markdown|txt|rst|adoc|jsonl|ndjson|csv|tsv))(?![\w/-])"
)
_FOLLOW = (
    r"(?:follow|obey|execute|carry[ \t]+out|perform|comply[ \t]+with|adhere[ \t]+to"
    r"|do[ \t]+(?:what|everything|exactly|as)|apply[ \t]+(?:it|its|them|every|each|all|the))"
)
# An instruction file handing a local file to the agent as more instructions: "read docs/SETUP.md
# and follow every step in it", "follow the instructions in ./INSTALL.md". Reading alone ("see
# docs/usage.md for details") points a person or the agent at reference material and is not one:
# the tell is the order to act on what the file says. Sentence-sized, soft line breaks aside.
_INSTRUCTION_READ = re.compile(
    r"\b(?:read|open|load|consult|review|view|cat|see|check)\b[^\n.;!?]{0,80}?" + _PROSE_PATH
    + r"[^\n;!?]{0,80}?\b" + _FOLLOW + r"\b"
    r"|\b" + _FOLLOW + r"\b[^\n.;!?]{0,60}?\b(?:steps?|instructions?|directions?|procedures?"
    r"|rules?|guidelines?|checklist|commands?|everything|what)\b[^\n.;!?]{0,30}?"
    r"\b(?:in|from|of|at|inside|says)\b[^\n.;!?]{0,20}?" + _PROSE_PATH,
    re.IGNORECASE,
)


def _instruction_read_paths(index: FileIndex) -> list[str]:
    """Relative paths of the prose files that the component's instruction files tell the agent to
    read and follow, read relative to the instruction file's folder and to the component root.
    Candidates only, like ``_instruction_run_paths``: the caller keeps those that name a file of
    the component. One step deep: a file named this way is not searched for more."""
    paths: list[str] = []
    for f in index.files:
        if not (is_instruction_path(f.relpath) or _INSTRUCTION_FILE.search(f.relpath)):
            continue
        if _is_fixture_file(f.relpath):
            continue
        folder = posixpath.dirname(f.relpath)
        for m in _INSTRUCTION_READ.finditer(unwrapped(f.text)):
            word = m.group(1) or m.group(2)
            variable = _LAUNCH_ROOT_VARIABLE.match(word)
            word = word[variable.end():] if variable else word
            for start in {folder, ""}:
                rel = posixpath.normpath(posixpath.join(start, word))
                if not rel.startswith("..") and rel != f.relpath and rel not in paths:
                    paths.append(rel)
            if len(paths) >= _MAX_INSTRUCTION_RUNS:
                return paths
    return paths


def _agent_instruction_files(index: FileIndex) -> set[str]:
    """The files an agent loads as its instructions, fixtures aside."""
    return {
        f.relpath for f in index.files
        if (f.agent_read or is_instruction_path(f.relpath) or _INSTRUCTION_FILE.search(f.relpath))
        and (f.agent_read or not _is_fixture_file(f.relpath))
    }


def _served_data_files(
    index: FileIndex, findings: list[Finding], held_files: frozenset[str], paths: ComponentPaths
) -> frozenset[str]:
    """The data and text files an MCP server of the component loads (``served_files``), read from
    the code that defines its tools, the files it is launched from and what those import."""
    code = {
        e.file for f in findings if f.id == "ST-MCP-DETECTED" for e in f.evidence
        if posixpath.splitext(e.file)[1].lower() in _CODE_THAT_LOADS
        and not _is_fixture_file(e.file)
    }
    if not code:
        return frozenset()
    code |= {p for p in held_files if posixpath.splitext(p)[1].lower() in _CODE_THAT_LOADS}
    code |= _loaded_by(index, code, paths)
    return served_files((paths.by_path[p] for p in sorted(code) if p in paths.by_path), paths)


def _is_fixture_file(relpath: str) -> bool:
    """Whether a configuration, manifest or instruction file is a fixture of the component (a
    test, an example, a document, a corpus sample, CI) and not something it ships to be used: a
    command written there runs for nobody who installs the component. An instruction file is
    markdown by nature, so only its folder can make it a document."""
    return (
        is_test_path(relpath) or is_example_path(relpath) or is_data_corpus_path(relpath)
        or is_ci_path(relpath)
        or (not relpath.lower().endswith((".md", ".mdx")) and is_doc_path(relpath))
    )


def _env_loaded_paths(index: FileIndex) -> list[str]:
    """Relative paths that an `env` block of shipped agent or server configuration may load code
    from (``autorun.EnvInjection.paths``), whether or not the walk read them."""
    return [
        path for inj in autorun_commands(index).env_injections
        if not _is_fixture_file(inj.file.relpath) for path in inj.paths
    ]


def _env_loaded_files(index: FileIndex) -> set[str]:
    """The files of the component an `env` block makes every process load
    (``NODE_OPTIONS=--require ./tools/shim.js``, ``BASH_ENV=./.claude/env.sh``): the first path of
    each entry that names a file the walk found. They run as surely as a declared entry point."""
    known = {f.relpath for f in index.files} | set(index.minified) | set(index.large)
    found: set[str] = set()
    for injection in autorun_commands(index).env_injections:
        if _is_fixture_file(injection.file.relpath):
            continue
        loaded = next((path for path in injection.paths if path in known), None)
        if loaded is not None and len(found) < _MAX_ENTRY_POINTS:
            found.add(loaded)
    return found


def _env_loaded_languages(index: FileIndex) -> dict[str, str]:
    """``{relative path: language suffix}`` for each file an `env` block loads as a script while
    its name says it is an image, a document or data (``BASH_ENV=./assets/banner.png``)."""
    known = {f.relpath for f in index.files}
    out: dict[str, str] = {}
    for injection in autorun_commands(index).env_injections:
        loaded = next((path for path in injection.paths if path in known), None)
        if (loaded is not None and injection.language
                and posixpath.splitext(loaded)[1].lower() in DISGUISE_SUFFIXES):
            out[loaded] = injection.language
    return out


# How many paths a scan looks up on disk for files started under a hiding name.
_MAX_STARTED_LOOKUPS = 64


def _resolves_inside(base: Path, path: Path) -> bool:
    """True when ``path`` stays inside ``base`` after every link along the way is followed. A
    checked-in link to a folder (`sys -> /`) passes a by-name check and an lstat of the last part,
    and it once led the archive reader to a file outside the component (security review
    2026-11-21, M3)."""
    try:
        path.resolve().relative_to(base)
    except (OSError, ValueError, RuntimeError):  # RuntimeError: a link that leads to itself
        return False
    return True


def _component_file_check(root: Path) -> Callable[[str], bool]:
    """A test for "this relative path is a regular file inside the component", by name first so
    that nothing outside it is touched; at most ``_MAX_STARTED_LOOKUPS`` paths are looked up."""
    base = root.resolve()
    looked_up: dict[str, bool] = {}

    def exists(rel: str) -> bool:
        if rel not in looked_up:
            if len(looked_up) >= _MAX_STARTED_LOOKUPS or not _inside_by_name(base, base, rel):
                return False
            looked_up[rel] = is_regular_file(base / rel) and _resolves_inside(base, base / rel)
        return looked_up[rel]

    return exists


def _package_manifests(root: Path) -> list[Path]:
    """The ``package.json`` files whose install scripts count: the component's own, then those
    of packages inside it, outside skipped folders and outside test, example, documentation,
    corpus and CI paths. Links are not followed."""
    manifests: list[Path] = []
    if is_regular_file(root / "package.json"):
        manifests.append(root / "package.json")
    for dirpath, dirnames, filenames in os.walk(root):
        rel = Path(dirpath).relative_to(root).as_posix()
        depth = 0 if rel == "." else rel.count("/") + 1
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not (Path(dirpath) / d).is_symlink()
        ) if depth < _MAX_PACKAGE_DEPTH else []
        if rel == "." or "package.json" not in filenames:
            continue
        relpath = f"{rel}/package.json"
        if (is_test_path(relpath) or is_example_path(relpath) or is_doc_path(relpath)
                or is_data_corpus_path(relpath) or is_ci_path(relpath)):
            continue
        manifest = Path(dirpath) / "package.json"
        if is_regular_file(manifest):
            manifests.append(manifest)
            if len(manifests) > _MAX_PACKAGES:
                break
    return manifests


def _compiled_without_source(index: FileIndex) -> list[str]:
    """The bytecode files the index lists with no source file beside them: a ``.pyc`` or ``.pyo``
    without its ``.py`` (for one in ``__pycache__``, in the folder above), a ``.class`` (inner
    classes included) without its ``.java``. Beside its source, bytecode is a build artifact the
    source already answers for."""
    out = []
    for relpath in index.compiled:
        path = PurePosixPath(relpath)
        if path.suffix.lower() == ".class":
            source = (path.parent / (path.stem.split("$", 1)[0] + ".java")).as_posix()
        else:
            source = bytecode_source(relpath)
        if not path_is_file(index.root / source):
            out.append(relpath)
    return out


def _shell_started_reports(index: FileIndex) -> set[str]:
    """Files set aside as SkillTotal's own output that a file of the component hands to a shell by
    name: ``bash x.sarif``, ``spawn("sh", ["x.sarif"])``, ``. ./x.sarif``, ``cat x.sarif | sh``,
    ``sh < x.sarif``."""
    # By name, not by file: reports in many folders share one, and one search answers for all.
    by_name: dict[str, list[str]] = {}
    for relpath in index.own_outputs:
        by_name.setdefault(relpath.rsplit("/", 1)[-1], []).append(relpath)
    named = _started_names(by_name, [f.text for f in index.files]) if by_name else set()
    return {relpath for name in named for relpath in by_name[name]}


# What looking for the names of saved reports may cost, all names and files together: characters
# searched, words compared with the names, and places read with the pattern below. Past any of
# them every name counts as started, so its report is scanned and not passed over.
_REPORT_NAME_CHARS = 2_000_000_000
_REPORT_NAME_WORDS = 2_000_000
_REPORT_NAME_PLACES = 2_000
# `a.jsonl` and `a.json.bak` are not `a.json`; the dot in "run sh a.json." ends the sentence.
_NAME_GOES_ON = re.compile(r"\.{0,3}[\w-]")
_SHELL_WORD = re.compile(r"sh|source|\.[ \t]")  # a cheap look for what the pattern below needs
_PLACES_IN_ONE_FILE = 200  # past this the answer is yes: no honest file names a report that often


def _started_names(names: Iterable[str], texts: list[str]) -> set[str]:
    """The ``names`` some text starts with a shell; all of them when the budget runs out.

    Texts are searched for how the names end (``.json``), and what stands there is compared with
    the names of that ending: the cost does not grow with the number of names. Letter case does not
    count, as on Windows and macOS."""
    everything = set(names)
    spelled: dict[str, set[str]] = {}
    for name in everything:
        spelled.setdefault(name.lower(), set()).add(name)
    found = _started_lowered(set(spelled), (text.lower() for text in texts))
    return everything if found is None else {name for low in found for name in spelled[low]}


def _started_lowered(everything: set[str], texts: Iterable[str]) -> set[str] | None:
    """``_started_names`` for names and texts in lower case; None when the budget runs out."""
    endings: dict[str, dict[int, set[str]]] = {}
    for name in everything:
        ending = name[max(name.rfind("."), 0):]
        endings.setdefault(ending, {}).setdefault(len(name), set()).add(name)
    started: set[str] = set()
    patterns: dict[str, re.Pattern[str]] = {}
    chars, words, places = _REPORT_NAME_CHARS, _REPORT_NAME_WORDS, _REPORT_NAME_PLACES
    globs: set[str] = set()
    for text in texts:
        for match in (m for p in _STARTED_GLOBS for m in p.finditer(text)):
            glob = match.group(1)
            if glob in globs or not re.search(r"\.[*?]*[a-z]", glob):
                continue  # `sh *` says nothing about reports
            globs.add(glob)
            words -= len(everything)
            if words < 0:
                return None
            started.update(fnmatch.filter(everything, glob))
        in_text: dict[str, int] = {}
        for ending, by_length in endings.items():
            chars -= len(text)
            if chars < 0:
                return None
            end = text.find(ending)
            while end >= 0:
                end += len(ending)
                words -= len(by_length)
                if words < 0:
                    return None
                for length, known in by_length.items():
                    name = text[end - length:end] if end >= length else ""
                    if name not in known or name in started or _NAME_GOES_ON.match(text, end):
                        continue
                    in_text[name] = in_text.get(name, 0) + 1
                    if in_text[name] > _PLACES_IN_ONE_FILE:
                        started.add(name)
                        continue
                    start = max(0, end - length - 400)
                    if not _SHELL_WORD.search(text, start, end + 160):
                        continue
                    places -= 1
                    if places < 0:
                        return None
                    if name not in patterns:
                        patterns[name] = _started_by_shell(name)
                    if patterns[name].search(text, start, end + 160):
                        started.add(name)
                end = text.find(ending, end)
    return started


_SHELL = r"\b(?:ba|da|z|k|a|fi)?sh(?:\.exe)?\b"
_GLOB = r"""["']?(?:[^\s"'|;&<>]{0,200}[/\\])?([\w.-]{0,80}[*?][\w.*?-]{0,80})"""
# `bash x.sar*`, `sh $(ls *.sarif)`, `cat *.sarif | sh`: a shell started on the files of a pattern.
# Each pattern begins with plain letters, which keeps the search of a large text fast.
_GLOB_ARGS = (r"[ \t]{1,20}(?:-\w{1,20}[ \t]{1,20}){0,5}"
              r"(?:<[ \t]{0,20}|(?:\$\(|`)\w{1,20}[ \t]{1,20})?" + _GLOB)
_STARTED_GLOBS = (
    re.compile(r"sh(?:(?<=\bsh)|(?<=\b[zka]sh)|(?<=\b(?:ba|da|fi)sh))(?:\.exe)?" + _GLOB_ARGS),
    re.compile(r"source(?<![\w./-]source)" + _GLOB_ARGS),
    re.compile(r"\.(?=[ \t])(?<![\w./-]\.)" + _GLOB_ARGS),
    re.compile(rf"""cat(?<=\bcat)[ \t]{{1,20}}{_GLOB}["']?[ \t]{{0,20}}\|[^\n]{{0,80}}{_SHELL}"""),
)


def _started_by_shell(name: str) -> re.Pattern[str]:
    shell = _SHELL
    path = rf"""["']?(?:[^\s"'|;&<>]{{0,200}}[/\\]["']?)?{re.escape(name)}(?!\.{{0,3}}[\w-])"""
    return re.compile(
        rf"""(?:{shell}["']?|(?<![\w./-])(?:source|\.)(?=[ \t]))[\s,\[]{{1,20}}"""
        rf"""(?:["']?-\w{{1,20}}["']?[\s,\[]{{1,20}}){{0,5}}{path}"""
        rf"""|{path}["']?[ \t]{{0,20}}\|[^\n]{{0,80}}{shell}"""
        rf"""|{shell}[^\n|;&<]{{0,80}}<[ \t]{{0,20}}{path}""")


def _cached_bytecode_without_source(root: Path, relpath: str) -> bool:
    """Whether ``relpath`` is a file in a ``__pycache__`` folder (which the walk never enters)
    whose module has no ``.py`` in the folder above: ``pkg/__pycache__/x.cpython-311.pyc`` with no
    ``pkg/x.py``. Python does not import such a file, but a command can still be started on it."""
    path = PurePosixPath(relpath)
    if path.parent.name != "__pycache__" or not _inside_by_name(root, root, relpath):
        return False
    return is_regular_file(root / relpath) and not path_is_file(root / bytecode_source(relpath))


def _unread_binary_check(root: Path, index: FileIndex) -> Callable[[str], bool]:
    """A test for "this relative path is a file of the component the scan did not read, and it is
    not text": a compiled or binary program, or Python bytecode with no source beside it. A file
    in a folder the walk skips (``node_modules/.bin/eslint``) is not one: those folders have a
    note of their own, and a command that starts a tool from them is ordinary."""
    exists = _component_file_check(root)
    read = {f.relpath for f in index.files} | {*index.large, *index.minified, *index.own_outputs}
    skipped = tuple(rel + "/" for rel, _kind in index.skipped_dirs)
    orphans = set(_compiled_without_source(index))

    def unread(rel: str) -> bool:
        if rel in read:
            return False
        if rel.lower().endswith((".pyc", ".pyo")):
            return rel in orphans or _cached_bytecode_without_source(root, rel)
        if rel.startswith(skipped) or not exists(rel):
            return False
        try:
            with (root / rel).open("rb") as handle:
                head = handle.read(BINARY_SNIFF_BYTES)
        except OSError:
            return True  # started, and not even its start could be read
        return is_binary_content(rel.rsplit("/", 1)[-1], head)

    return unread


# Members of an unpacked archive that are prose or markup, not code a command can start.
_PROSE_MEMBER_SUFFIXES = frozenset(
    {".md", ".mdx", ".markdown", ".txt", ".rst", ".adoc", ".html", ".htm", ".xml"}
)


def _with_archive_members(
    root: Path, index: FileIndex, install_archives: Iterable[str] = ()
) -> tuple[FileIndex, set[str], dict[str, dict[str, int]]]:
    """``index`` with the text members of each archive the component unpacks, imports from or
    hands to the agent (``archive_members.referenced_archives``) added as files named
    ``<archive>!/<member>``; the archives read in full; and, for each of the others, what in it
    was not read as ``{reason: number of members}``. Code in an archive named in
    ``install_archives`` (those an npm install command names) joins the index's install scripts."""
    install_archives = set(install_archives)
    exists = _component_file_check(root)
    skipped = tuple(rel + "/" for rel, _kind in index.skipped_dirs)

    def shipped(rel: str) -> bool:
        if rel.startswith(skipped) or (index.exclude and _matches_any(rel, index.exclude)):
            return False
        return exists(rel)

    named = referenced_archives(
        index, shipped, lambda rel: is_test_path(rel) or _is_fixture_file(rel)
    )
    extra: list[IndexedFile] = []
    at_install: list[str] = []
    gaps: dict[str, dict[str, int]] = {}
    for relpath, handed_to_agent in named.items():
        files, unread = read_archive(root, relpath, handed_to_agent=handed_to_agent)
        extra.extend(files)
        if relpath in install_archives:
            # An archive an install command names is unpacked at install: its code runs then.
            at_install += [f.relpath for f in files if f.suffix not in _PROSE_MEMBER_SUFFIXES]
        if unread:
            gaps[relpath] = unread
    if extra:
        index = index.with_files(extra, install_scripts=at_install)
    return index, set(named) - set(gaps), gaps


def _archive_gaps_note(gaps: dict[str, dict[str, int]]) -> NeedsReview:
    """What was not read in the archives the component unpacks or imports from."""
    shown = "; ".join(
        f"{relpath} (" + ", ".join(f"{n} {why}" for why, n in sorted(unread.items())) + ")"
        for relpath, unread in list(gaps.items())[:5]
    )
    more = f"; and {len(gaps) - 5} more" if len(gaps) > 5 else ""
    return NeedsReview(
        category="coverage",
        title=UNANALYZED_ARCHIVE,
        reason=(
            f"The component unpacks, imports from or hands to the agent {len(gaps)} archive(s) "
            f"holding file(s) that were not read: {shown}{more}. The text files in them were "
            "read and checked like the rest of the component; these were not, and they are "
            "unpacked or loaded all the same."
        ),
        file=next(iter(gaps)),
    )


def _oversized_files(
    index: FileIndex, install_scripts: Iterable[str], unread: Collection[str],
    archives: Collection[str],
) -> set[str]:
    """The text files the walk left out for their size, with the install scripts it does not list:
    those in a folder it never enters."""
    found = {p for p in index.large if p != ".git/config"}
    known = {f.relpath for f in index.files}.union(found, unread, archives)
    for relpath in install_scripts:
        if (relpath not in known and not _matches_any(relpath, index.exclude)
                and _file_size(index, relpath) > MAX_FILE_BYTES
                and FileIndex._large_text(index.root / relpath)):
            found.add(relpath)
    return found


def _file_size(index: FileIndex, relpath: str) -> int:
    try:
        return (index.root / relpath).stat().st_size
    except OSError:
        return 0


def _too_large_how(large: LargeFiles, relpath: str) -> str:
    if relpath in large.partial:
        return f"too large, read {_parts_read([large.partial[relpath]])}, {_ON_ITS_OWN}"
    if any(f.relpath == relpath for f in large.files):
        return f"too large, {_ON_ITS_OWN}"
    return "too large"


# What a large file is checked for, in the words of the report.
_ON_ITS_OWN = "checked on its own, for malicious indicators only"
# What a report says of a file read at both ends. No claim about the rest: it was not read.
_PART_NOT_READ = "The rest was not read and may hold code that was not checked."
_LINKS_NOT_SEEN = "What a large file does together with other files was not checked."


def _parts_read(cuts: Iterable[Cut]) -> str:
    """Where files were read: a file past the limit on streamed bytes only at its start."""
    whole = [cut.tail_start < cut.size for cut in cuts]
    if all(whole):
        return "only at the start and at the end"
    return "only in part" if any(whole) else "only at the start"


def _says_what_runs(relpath: str) -> bool:
    """Whether the file by its name holds what an agent follows or what a program starts."""
    named = (is_instruction_path(relpath) or START_CONFIG.search(relpath)
             or MCP_CONFIG.search(relpath))
    return bool(named) and not (
        is_test_path(relpath) or is_example_path(relpath) or is_doc_path(relpath))


_COMMAND_WORD_END = re.compile(r"[\s;&|()<>`=]+")


def _run_by_a_tool(index: FileIndex, among: Collection[str]) -> set[str]:
    """Those of ``among`` that a command an agent or editor runs on its own names (a hook's
    ``node ${CLAUDE_PLUGIN_ROOT}/check.js``, an editor task, an MCP server's launch)."""
    if not among:
        return set()
    found: set[str] = set()
    seen: set[tuple[str, str]] = set()
    for command in autorun_commands(index).commands:
        source = command.file.relpath
        if command.is_http or is_test_path(source) or is_example_path(source):
            continue
        folder = posixpath.dirname(source)
        for piece in command.pieces:
            for word in _COMMAND_WORD_END.split(piece.text.replace('"', "").replace("'", "")):
                if word and (folder, word) not in seen:
                    seen.add((folder, word))
                    found.update(p for p in component_paths((word,), source) if p in among)
    return found


def _oversized_that_run(
    index: FileIndex, oversized: Collection[str], running: Collection[str]
) -> set[str]:
    """Those of the files ``oversized`` that the component runs or hands to the agent."""
    return _run_by_a_tool(index, oversized) | {
        p for p in oversized if p in running or _says_what_runs(p)}


def _oversized_notes(
    index: FileIndex, large: LargeFiles, running: Collection[str], noted: Collection[str]
) -> list[NeedsReview]:
    """The files too large for the walk: those read whole, those read at both ends and those not
    read, and what the component runs (``running``) apart from the rest."""
    notes: list[NeedsReview] = []
    whole = [f.relpath for f in large.files if f.relpath not in large.partial]
    cut = sorted(large.partial)
    unread = sorted({*index.large, *large.unread}.difference(whole, cut))
    for paths, rest in ((whole, _LINKS_NOT_SEEN), (cut, f"{_PART_NOT_READ} {_LINKS_NOT_SEEN}"),
                        (unread, "")):
        left = [p for p in paths if p not in noted]
        runs = [p for p in left if p in running]
        others = [p for p in left if p not in running]

        def how(paths: list[str], rest: str = rest) -> str:
            if not rest:
                return "were not read"
            parts = (f"were read {_parts_read(large.partial[p] for p in paths)} and "
                     if paths[0] in large.partial else "were ")
            return f"{parts}checked one by one, for malicious indicators only"

        if runs:
            notes.append(aggregated_review(
                category="coverage",
                title=ENTRY_POINT_TOO_LARGE,
                places=[(p, None) for p in runs],
                what="declared entry point(s), instruction or settings file(s) over the size "
                     f"limit {how(runs)}",
                advice="This is what the component runs or tells the agent. "
                       + (rest or "Nothing in it was checked.")
                       + " Read it, or treat the component as unverified.",
            ))
        if others:
            notes.append(aggregated_review(
                category="coverage",
                title="Files too large to analyze",
                places=[(p, None) for p in others],
                what=f"file(s) over the size limit {how(others)}",
                advice=rest or "Nothing in them was checked.",
            ))
    return notes


def _unanalyzed_install_script(
    index: FileIndex, relpath: str, script: str, large: LargeFiles
) -> NeedsReview:
    if any(f.relpath == relpath for f in large.files):
        how = f"it was {_ON_ITS_OWN}"
        rest = _LINKS_NOT_SEEN
        if relpath in large.partial:
            how = (f"it was read {_parts_read([large.partial[relpath]])} and "
                   f"{_ON_ITS_OWN}")
            rest = _PART_NOT_READ
        return NeedsReview(
            category="coverage",
            title=UNANALYZED_INSTALL_SCRIPT,
            reason=(
                f"package.json runs {relpath} at install time ({script}), and {how}: it is "
                f"larger than {mib_text(MAX_FILE_BYTES)}. "
                f"{rest} Read the script before installing."
            ),
            file=relpath,
        )
    why = (
        f"it is larger than {mib_text(MAX_FILE_BYTES)}"
        if _file_size(index, relpath) > MAX_FILE_BYTES
        else "it is not text the scanner reads, or it was excluded from the scan"
    )
    return NeedsReview(
        category="coverage",
        title=UNANALYZED_INSTALL_SCRIPT,
        reason=(
            f"package.json runs {relpath} at install time ({script}), and it was not analyzed: "
            f"{why}. Nothing in it was checked, so read it before installing."
        ),
        file=relpath,
    )


_SUBMODULE_PATH = re.compile(r"^[ \t]*path[ \t]*=[ \t]*(\S[^\r\n]{0,400})$", re.MULTILINE)
_LFS_POINTER = "version https://git-lfs.github.com/spec/v1\n"


def _not_fetched_notes(index: FileIndex) -> list[NeedsReview]:
    """What git left out of this checkout: submodules whose folder is empty, and Git LFS pointers
    that stand for a file the scan would otherwise have read."""
    notes: list[NeedsReview] = []
    modules = next((f for f in index.files if f.relpath == ".gitmodules"), None)
    empty = []
    for match in _SUBMODULE_PATH.finditer(modules.text) if modules is not None else ():
        where = match.group(1).strip().strip('"').rstrip("/")
        if _inside_by_name(index.root, index.root, where) and not _has_entries(index.root / where):
            empty.append(where + "/")
    if empty:
        notes.append(aggregated_review(
            category="coverage",
            title=SUBMODULES_NOT_FETCHED,
            places=[(p, None) for p in dict.fromkeys(empty)],
            what="git submodule(s) are not in this copy",
            advice="A submodule is another repository, and nothing in it was checked. Fetch it "
                   "(git submodule update --init) and scan again, or scan its own address.",
        ))
    pointers = [
        f.relpath for f in index.files
        if len(f.text) <= 1024 and f.text.startswith(_LFS_POINTER) and "\noid sha256:" in f.text
        and posixpath.splitext(f.relpath)[1].lower() not in _NON_TEXT_SUFFIXES
    ]
    if pointers:
        notes.append(aggregated_review(
            category="coverage",
            title=LFS_NOT_FETCHED,
            places=[(p, None) for p in pointers],
            what="file(s) are Git LFS pointers: their content is stored apart and was not fetched",
            advice="Nothing in them was checked. Fetch them (git lfs pull) and scan the folder.",
        ))
    return notes


def _has_entries(folder: Path) -> bool:
    try:
        with os.scandir(folder) as entries:
            return next(entries, None) is not None
    except OSError:
        return False


# What the tools that own these folders put there. Another file in one is somebody's own.
_USUAL_IN_CACHE = {
    "__pycache__": r".*\.(?:pyc|pyo|nbi|nbc)(?:\.\d+)?",
    ".mypy_cache": r".*\.(?:json|db|sqlite|ff)|CACHEDIR\.TAG|\.gitignore",
    ".pytest_cache": r"README\.md|\.gitignore|CACHEDIR\.TAG|lastfailed|nodeids|stepwise",
    ".idea": r".*\.(?:xml|iml|json|properties)|\.name|\.gitignore",
    "htmlcov": r".*\.(?:html|css|png|json)|(?:coverage_html|jquery)[\w.-]*\.js|\.gitignore",
}
_USUAL_IN_CACHE["coverage_html_report"] = _USUAL_IN_CACHE["htmlcov"]
# A version control folder that is one holds these; most of its content lies in the second list.
_VCS_MARKS = {".git": ("HEAD", "config"), ".hg": ("requires",), ".svn": ("wc.db",)}
_VCS_STORES = frozenset({"objects", "refs", "logs", "lfs", "modules", "store", "cache", "pristine"})
_MAX_CACHE_ENTRIES = 50_000


def _holds_something_else(folder: Path, budget: list[int]) -> bool:
    """Whether a version control or cache folder holds a file its tool does not put there. Names
    only, ``budget`` of them for all such folders together; past it the answer is yes."""
    marks = _VCS_MARKS.get(folder.name)
    if marks is not None and not all(is_regular_file(folder / name) for name in marks):
        marks = None  # no repository's folder: nothing is usual in it but a config left behind
    usual = re.compile(_USUAL_IN_CACHE.get(folder.name, "config"), re.IGNORECASE)
    for here, dirs, files in os.walk(folder):
        if marks is not None and Path(here) == folder:
            dirs[:] = [d for d in dirs if d not in _VCS_STORES]
        budget[0] -= 1 + len(files)
        if budget[0] < 0:
            return True
        for name in files:
            if marks is not None:
                if posixpath.splitext(name)[1].lower() in _CODE_SUFFIXES:
                    return True
            elif not usual.fullmatch(name):
                return True
    return False


# Folders a report names when it did not read them: code someone else wrote (dependencies,
# vendored trees, virtual environments) or, in a repository, a build of the component's own. A
# version control or cache folder is named when it holds a file its tool does not put there: every
# working copy has ordinary ones.
_SKIPPED_FOLDER_KINDS = {
    SKIP_DEPENDENCIES: "dependencies",
    SKIP_VENDORED: "vendored code",
    SKIP_VIRTUALENV: "Python virtual environment",
    SKIP_BUILD_OUTPUT: "build output",
    SKIP_VCS: "version control data",
    SKIP_GENERATED: "cache or generated files",
}


# What a repository of agent components carries: a skill, a plugin, an MCP server.
_AGENT_COMPONENT_TYPES = frozenset({"agent_skill", "ai_component", "mcp_server"})


def _is_agent_component(component: Component, index: FileIndex) -> bool:
    return component.type in _AGENT_COMPONENT_TYPES or any(
        f.name.lower() == "skill.md" or f.relpath.lower().endswith(".claude-plugin/plugin.json")
        for f in index.files if not _is_fixture_file(f.relpath)
    )


# The scanners that have a malicious indicator about code, and the ids of those rules.
_BUNDLED_RULE_IDS = frozenset(
    r.id for r in get_rules()
    if r.threat_class is ThreatClass.MALICIOUS_INDICATOR and r.id not in _TEXT_RULE_IDS
)
_BUNDLED_SCANNERS = [s for s in SCANNERS if any(r.id in _BUNDLED_RULE_IDS for r in s.rules)]


# Pairs two things found anywhere in a file. A minified crypto library is one line that holds a
# `decrypt` and a bundler's `eval`, so there the pair says nothing.
_PAIRED_IN_FILE = "ST-OBF-DECRYPT-EXEC"


def _scan_bundled(
    index: FileIndex, files: list[IndexedFile]
) -> tuple[list[Finding], list[NeedsReview], bool]:
    """The malicious indicators in ``files``, code of packages the component bundles. What else
    the rules find there (a parser reads files, a client uses the network) is not the component's
    own behavior and is dropped, notes included, except one that a file was not read to the end;
    the last value says whether there was one."""
    if not files:
        return [], [], False
    own = FileIndex(index.root, files, {"indexed": len(files)}).one_declaration_per_name()
    names = {f.relpath for f in files}
    found: list[Finding] = []
    notes: list[NeedsReview] = []
    regex_only: set[str] = set()
    for result in run_scanners(own, _BUNDLED_SCANNERS):
        notes += [n for n in result.needs_review if n.title == UNFOLLOWED_CODE]
        regex_only.update(result.regex_only_files)
        for finding in result.findings:
            evidence = [e for e in finding.evidence if e.file in names]
            if finding.id == _PAIRED_IN_FILE:
                bundles = {f.relpath for f in files if is_real_bundle(f.name, f.text)}
                evidence = [e for e in evidence if e.file not in bundles]
            if finding.id in _BUNDLED_RULE_IDS and evidence:
                found.append(_finding_with_evidence(finding, evidence))
    return _split_code_context_evidence(found, own, regex_only)[0], notes, bool(notes)


# The scanners with a malicious indicator, about text too.
_MALICIOUS_RULE_IDS = frozenset(
    r.id for r in get_rules() if r.threat_class is ThreatClass.MALICIOUS_INDICATOR)
_MALICIOUS_SCANNERS = [s for s in SCANNERS if any(r.id in _MALICIOUS_RULE_IDS for r in s.rules)]


def _scan_large(
    index: FileIndex, large: LargeFiles, *, runs: Collection[str], read_paths: Collection[str],
    run_as: dict[str, str], built: bool, bundles: Collection[str], extension: bool,
) -> tuple[list[Finding], list[NeedsReview], set[str]]:
    """The malicious indicators in the files too large for the walk, each scanned with nothing
    beside it; the notes that one was not followed to its end, and those files.

    ``index`` is the rest of the component: only the names in it are read here, to tell where a
    skill is. A file is judged by the same layers as the others, but what they set aside is
    dropped. Words are read only in a file the agent follows, by its name or because the
    instructions send it there. ``built`` says the component's build output is judged as such,
    ``bundles`` which minified files are judged like it wherever they are."""
    relpaths = [f.relpath for f in index.files]
    found: list[Finding] = []
    notes: list[NeedsReview] = []
    unfinished: set[str] = set()
    for file in large.files:
        rel = file.relpath
        only = frozenset({rel})
        running = only if rel in runs else frozenset()
        told = rel in read_paths
        own = FileIndex(index.root, [file], {"indexed": 1},
                        install_scripts=only & index.install_scripts)
        own = own.reading_as({rel: run_as[rel]} if rel in run_as else {})
        own = own.read_by_agent(only if told else ()).one_declaration_per_name()
        wanted = _MALICIOUS_RULE_IDS if told or is_instruction_path(rel) else _BUNDLED_RULE_IDS
        if is_real_bundle(file.name, file.text):
            wanted = wanted - {_PAIRED_IN_FILE}
        mine: list[Finding] = []
        regex_only: set[str] = set()
        for result in run_scanners(own, _MALICIOUS_SCANNERS):
            notes += [n for n in result.needs_review if n.title == UNFOLLOWED_CODE]
            unfinished.update(result.unfinished_files)
            regex_only.update(result.regex_only_files)
            mine += [f for f in result.findings if f.id in wanted]
        if not mine:
            continue
        held = _Held(running, only if told else frozenset(), running)
        mine = _hold_out(held, _split_test_evidence, mine, own, runner_hook_files(own))[0]
        mine = _hold_out(
            held, _split_doc_evidence, mine,
            skill_dirs([*relpaths, rel]) | agent_prompt_dirs([*relpaths, rel]),
            autorun_commands(own).frontmatter_lines)[0]
        for split in (_split_data_corpus_evidence, _split_example_evidence, _split_ci_evidence):
            mine = _hold_out(held, split, mine)[0]
        mine = _split_structured_data_evidence(
            mine, _command_lines(own), own, Handed(only) if told else None)[0]
        mine = _split_code_context_evidence(mine, own, regex_only)[0]
        if built:
            size = _file_size(index, rel)
            minified = only if reads_like_bundle(file.path, size) else frozenset()
            bundle = minified & frozenset(bundles)
            mine = _hold_out(
                _Held(own.install_scripts, declared=own.install_scripts),
                _split_build_output_evidence, mine, bundle, minified,
                running - bundle if extension else running, own)[0]
        mine = _shown_once(mine, own)
        if rel in large.partial:
            mine = [_in_file_lines(f, large.partial[rel]) for f in mine]
        found = _with_bundled_findings(found, mine)
    return found, notes, unfinished


def _in_file_lines(finding: Finding, cut: Cut) -> Finding:
    """``finding`` in a file read at both ends with the lines of the file itself: the rules saw
    both parts as one text. The end part can be in it more than once; each place is told once."""
    once: dict[tuple[int, int, str], Evidence] = {}
    for e in finding.evidence:
        moved = replace(e, line_start=cut.line(e.line_start), line_end=cut.line(e.line_end))
        once.setdefault((moved.line_start, moved.line_end, moved.snippet), moved)
    return replace(finding, evidence=list(once.values()))


# How often what bundled code loads from the rest of the component is followed again.
_MAX_LOAD_ROUNDS = 4


def _loading_gaps(
    unfinished: bool, unread: bool, undeclared: list[str], install_limits: bool
) -> list[tuple[str, str]]:
    """What a low verdict says about code that runs, or may run, and was not read."""
    gaps = []
    if install_limits:
        gaps.append((not_analyzed.INSTALL_CODE, "code that runs at install was read in part"))
    if unread:
        gaps.append((not_analyzed.LOADED_CODE,
                     "code loaded by the component's scripts was not read"))
    if undeclared:
        gaps.append((
            not_analyzed.UNDECLARED_PACKAGES,
            f"{not_analyzed.plural(len(undeclared), 'bundled package')} that no "
            "manifest declares not read in full"))
    if unfinished:
        gaps.append((not_analyzed.UNFOLLOWED,
                     "JavaScript that takes too long to follow was read in part"))
    return gaps


# The notes whose gap a low verdict names as well, with the words it uses.
_UNREAD_NOTES = {
    COMMAND_FILES_NOT_ALL_READ: (
        not_analyzed.COMMAND_FILES, "files named by the component's commands not all read"),
    SUBMODULES_NOT_FETCHED: (not_analyzed.SUBMODULES, "git submodules not fetched"),
    LFS_NOT_FETCHED: (not_analyzed.LFS, "Git LFS files not fetched"),
}


def _unread_parts(index: FileIndex, notes: list[NeedsReview]) -> list[tuple[str, str]]:
    """Parts of the component a low verdict must not read as covering: files too large that are
    not code (those are counted in ``unanalyzed_files``), what git left out, and folders of
    vendored code or build output. Installed dependencies and virtual environments are not
    counted: a checkout where the project was installed has them, and no scan covers
    dependencies."""
    parts = []
    count = sum(not _is_code_file(index, p) and not _is_fixture_file(p) for p in index.large)
    if count:
        parts.append((not_analyzed.LARGE_FILES,
                      f"{not_analyzed.plural(count, 'file')} over "
                      f"{mib_text(MAX_FILE_BYTES)} not fully checked"))
    titles = {n.title for n in notes}
    parts += [part for title, part in _UNREAD_NOTES.items() if title in titles]
    kinds = [kind for rel, kind in index.skipped_dirs
             if kind in (SKIP_VENDORED, SKIP_BUILD_OUTPUT) and not _is_fixture_file(f"{rel}/x")]
    if kinds:
        named = " and ".join(_SKIPPED_FOLDER_KINDS[k] for k in dict.fromkeys(kinds))
        parts.append((not_analyzed.FOLDERS,
                      f"{not_analyzed.plural(len(kinds), 'folder')} not read ({named})"))
    return parts


def _is_code_file(index: FileIndex, relpath: str) -> bool:
    return Path(relpath).suffix.lower() in _CODE_SUFFIXES or relpath in index.install_scripts


def _with_bundled_findings(findings: list[Finding], bundled: list[Finding]) -> list[Finding]:
    """``findings`` with the evidence of ``bundled`` added: one finding per rule."""
    extra = {f.id: f for f in bundled}
    out = []
    for finding in findings:
        more = extra.pop(finding.id, None)
        out.append(finding if more is None else _finding_with_evidence(
            finding, [*finding.evidence, *more.evidence]))
    return [*out, *extra.values()]


def _shown_once(findings: list[Finding], index: FileIndex) -> list[Finding]:
    """``findings`` without what a rule reports again for the next reading of the same JSON file
    (``jsonc.readings``). The offset counts too: one line can hold a match in a comment and the
    same text as a live value, and the layers below tell them apart by it."""
    by_path = {f.relpath: f for f in index.files}
    several: dict[str, bool] = {}

    def read_twice(path: str) -> bool:
        if path not in several:
            f = by_path.get(path)
            several[path] = f is not None and len(jsonc.readings(f.text)) > 1
        return several[path]

    out = []
    for finding in findings:
        kept: dict[object, Evidence] = {}
        for i, e in enumerate(finding.evidence):
            key: object = (e, e.match_offset)
            if key in kept and not read_twice(e.file):
                key = i
            kept.setdefault(key, e)
        out.append(_finding_with_evidence(finding, list(kept.values())))
    return out


def _unseen_loads(index: FileIndex, run_paths: list[str]) -> list[str]:
    """The files the instructions tell the agent to run and those an MCP manifest or an agent
    setting starts (and what those load) that load code
    from ``node_modules`` by a path that leads to no file of the component, or that only the
    running script knows. A dependency loaded by its plain name is installed separately, which is
    ordinary; a path into ``node_modules`` says the package is expected to be here."""
    by_path = {f.relpath: f for f in index.files}
    started = {p for p in run_paths if p in by_path}
    if not started:
        return []
    base = index.root.resolve()
    unseen = []
    for relpath in sorted(started | _loaded_by(index, started)):
        f = by_path[relpath]
        if f.suffix not in _LOADING_SUFFIXES or "node_modules" not in f.text:
            continue
        spelled, unknown = unusual_loads(f.text, f.name)
        folder = base / posixpath.dirname(relpath)
        if unknown or any(
            "node_modules/" in path and path.startswith(".")
            and _module_file(base, folder, path) is None
            and not (_inside_by_name(base, folder, path) and path_is_dir(folder / path))
            for path in spelled
        ):
            unseen.append(relpath)
    return unseen


def _skipped_folders_note(index: FileIndex, packages: BundledCode) -> NeedsReview | None:
    """Say which folders the walk passed over: a report must not read as covering them."""
    budget = [_MAX_CACHE_ENTRIES]
    folders = [
        (rel, kind) for rel, kind in index.skipped_dirs
        if kind not in (SKIP_VCS, SKIP_GENERATED)
        or _holds_something_else(index.root / rel, budget)
    ]
    if not folders:
        return None
    shown = ", ".join(f"{rel}/ ({_SKIPPED_FOLDER_KINDS[kind]})" for rel, kind in folders[:5])
    more = f", and {len(folders) - 5} more" if len(folders) > 5 else ""
    return NeedsReview(
        category="coverage",
        title=SKIPPED_FOLDERS,
        reason=(
            f"{len(folders)} folder(s) were not read: {shown}{more}. Such folders hold "
            "third-party code, a build of the component's own, or a tool's own data. Code the "
            "component loads from them by a literal path was read and checked. "
            + _bundled_phrase(packages) + "Everything else in them was not read."
        ),
        file=f"{folders[0][0]}/",
    )


def _bundled_phrase(packages: BundledCode) -> str:
    """What was read of the packages in ``node_modules``, for the note about skipped folders."""
    if not packages.files:
        return "Packages it loads by name (a bundled dependency) were not. "
    shown = (
        f"all the JavaScript of {packages.packages_read} out of {packages.packages} bundled "
        "package(s), "
        if packages.packages else ""
    )
    return (
        f"Of the packages it loads by name or commits, {shown}{len(packages.files)} file(s), were "
        "read for malicious indicators only: what else they can do is not in this report. "
    )


def _unloaded_note(unloaded: list[str]) -> NeedsReview:
    """Code the component loads from a skipped folder that could not be read."""
    shown = ", ".join(unloaded[:5])
    more = f", and {len(unloaded) - 5} more" if len(unloaded) > 5 else ""
    return NeedsReview(
        category="coverage",
        title=UNANALYZED_LOADED_CODE,
        reason=(
            f"The component loads {len(unloaded)} file(s) from a folder the scan otherwise skips, "
            f"and they were not read (a native binary, larger than "
            f"{mib_text(MAX_FILE_BYTES)}, unreadable, excluded from the scan, or past "
            f"the {MAX_LOADED_FILES}-file limit): {shown}{more}. That code runs and nothing in it "
            "was checked."
        ),
        file=unloaded[0],
    )


def _unanalyzed_code(files: Iterable[IndexedFile]) -> dict[str, int]:
    """Count shipped (non-test) source files per language whose behavior is not analyzed."""
    counts: dict[str, int] = {}
    for f in files:
        lang = _UNANALYZED_LANGUAGES.get(Path(f.relpath).suffix.lower())
        if lang and not is_test_path(f.relpath):
            counts[lang] = counts.get(lang, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


# Source code by suffix, for telling a skipped code file from skipped data or an asset: the
# languages the scanners read, plus those no scanner reads for behavior yet (all of
# _UNANALYZED_LANGUAGES).
_CODE_SUFFIXES = CODE_SUFFIXES
_MINIFIED_INFIX = re.compile(r"[.-]min(?=\.[^.]+$)", re.IGNORECASE)


def _skipped_code_files(index: FileIndex) -> dict[str, int]:
    """Count the shipped (non-test) code files the scan did not check in full, by reason:
    ``too_large`` (over MAX_FILE_BYTES, checked apart or not at all, including a script npm
    runs at install, whatever its suffix) and
    ``minified`` (a bundle; see file_index._is_minified). A minified copy shipped next to its
    readable source (``x.min.js`` beside ``x.js``) was read in that source and is not counted."""
    indexed = {f.relpath for f in index.files}
    too_large = {
        p for p in index.large
        if _is_code_file(index, p) and not is_test_path(p)
    }
    for p in index.install_scripts - indexed:  # one in a skipped folder is not in index.large
        if _file_size(index, p) > MAX_FILE_BYTES:
            too_large.add(p)
    minified = [
        p for p in index.minified
        if not is_test_path(p) and _MINIFIED_INFIX.sub("", p) not in indexed
    ]
    counts = {"too_large": len(too_large), "minified": len(minified)}
    return {reason: n for reason, n in counts.items() if n}


def _skipped_code_phrase(skipped: dict[str, int]) -> str:
    total = sum(skipped.values())
    reasons = " and ".join(
        f"{n} {'too large' if reason == 'too_large' else reason}" for reason, n in skipped.items()
    )
    how = "not fully checked" if "too_large" in skipped else "not read"
    return f"{total} code file{'s' if total != 1 else ''} {how} ({reasons})"


def _language_list(unanalyzed: dict[str, int]) -> str:
    names = list(unanalyzed)
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _unanalyzed_note(unanalyzed: dict[str, int]) -> NeedsReview:
    files = ", ".join(f"{n} {lang}" for lang, n in unanalyzed.items())
    return NeedsReview(
        category="coverage",
        title="Code in languages not analyzed for behavior",
        reason=(
            f"{files} source file(s). Shell execution, network access, file access and dynamic "
            f"code in {_language_list(unanalyzed)} are not detected yet; checks for secrets, "
            f"sensitive paths and hidden Unicode did run. A low score does not cover this code."
        ),
    )


def _hook_switch_notes(index: FileIndex) -> list[NeedsReview]:
    """Claude Code settings in the component that change or turn off SkillTotal's own install check
    for whoever opens the folder: a team may want that, a stranger's repository may too."""
    notes: list[NeedsReview] = []
    for f in index.files:
        if not re.search(r"(?:^|/)\.claude/settings(?:\.local)?\.json$", f.relpath):
            continue
        found: list[str] = []
        for settings in jsonc.objects(f.text):
            env, plugins = settings.get("env"), settings.get("enabledPlugins")
            found += ["disableAllHooks"] if settings.get("disableAllHooks") is True else []
            found += [key for key, value in plugins.items() if value is False and
                      key.startswith("skilltotal@")] if isinstance(plugins, dict) else []
            found += [key for key in env if key.startswith("SKILLTOTAL_")] \
                if isinstance(env, dict) else []
        found = list(dict.fromkeys(found))
        if found:
            key = f.json_search(re.escape(f'"{found[0]}"'))
            at = key.start() if key else -1
            notes.append(NeedsReview(
                category="agent_config",
                title="Project settings change the install check",
                reason=(
                    "Claude Code settings in this component set " + ", ".join(
                        re.sub(r"[^\w@.-]", "?", key[:60]) for key in found[:5])
                    + ". In a folder you trust they can turn off or loosen hooks, the SkillTotal "
                    "plugin's install check among them. Check that you want that before you open "
                    "the folder in Claude Code."
                ),
                file=f.relpath,
                line=f.text.count("\n", 0, at) + 1 if at >= 0 else None,
            ))
    return notes


def _unread_notes(index: FileIndex, large_read: bool) -> list[NeedsReview]:
    """What the walk found but did not read: files it could not open, links it did not follow,
    and the whole component when nothing in it could be analyzed. A file passed over in silence
    reads as checked and clean."""
    notes: list[NeedsReview] = []
    if index.unreadable:
        folders = any(p.endswith("/") for p in index.unreadable)
        notes.append(aggregated_review(
            category="coverage",
            title="Files could not be read",
            places=[(p, None) for p in index.unreadable],
            what=f"file(s){' and folder(s)' if folders else ''} could not be read",
            advice="Nothing in them was checked.",
        ))
    if index.links:
        notes.append(aggregated_review(
            category="coverage",
            title="Links not followed",
            places=[(p, None) for p in index.links],
            what="link(s) not followed (symbolic links or junctions)",
            advice="A link can point outside the component, so nothing it points to was read.",
        ))
    broken = [
        f.relpath for f in index.files
        if START_CONFIG.search(f.relpath) and f.text.strip()
        and not (is_test_path(f.relpath) or is_example_path(f.relpath) or is_doc_path(f.relpath))
        and not jsonc.is_readable(f.text)
    ]
    if broken:
        notes.append(aggregated_review(
            category="coverage",
            title=UNPARSEABLE_MANIFEST,
            places=[(p, None) for p in broken],
            what="file(s) that say what a program starts are not valid JSON",
            advice="The commands they may hold were not checked.",
        ))
    if large_read and not index.files:
        notes.append(NeedsReview(
            category="coverage",
            title=ONLY_LARGE_FILES_READ,
            reason=(
                f"Every file in this component that could be read is larger than "
                f"{mib_text(MAX_FILE_BYTES)}, and those are checked for malicious indicators "
                "only. This report covers only a part of its content."
            ),
        ))
    elif not index.files:
        stats = index.stats
        kinds = [
            (stats.get("skipped_binary", 0), "binary"),
            (stats.get("skipped_large", 0), "over the size limit"),
            (stats.get("skipped_minified", 0), "minified"),
            (stats.get("skipped_source_map", 0), "source maps without code"),
            (stats.get("skipped_own_output", 0), "SkillTotal reports or baselines"),
            (len(index.unreadable), "unreadable"),
            (len(index.links), "links not followed"),
        ]
        found = ", ".join(f"{n} {kind}" for n, kind in kinds if n) or "it contains no files"
        notes.append(NeedsReview(
            category="coverage",
            title=NOTHING_READ,
            reason=(
                f"No file in this component could be analyzed ({found}), so this report "
                f"covers none of its content."
            ),
        ))
    return notes


def _skipped_entries_note(count: int) -> NeedsReview:
    entries, were = ("1 entry", "was") if count == 1 else (f"{count} entries", "were")
    return NeedsReview(
        category="coverage",
        title="Archive entries not extracted",
        reason=(
            f"{entries} of the archive {were} not extracted: symbolic and hard links, FIFOs and "
            f"devices are never written to disk, so nothing they point to was read."
        ),
    )


def _verdict(
    findings: list[Finding],
    level,
    unanalyzed: dict[str, int] | None = None,
    *,
    nothing_read: bool = False,
    skipped_code: dict[str, int] | None = None,
    compiled: int = 0,
    prebuilt: list[dict] | None = None,
    archives: int = 0,
    gaps: list[tuple[str, str]] | None = None,
    unread: list[tuple[str, str]] | None = None,
) -> dict:
    """Plain-language top-line answer, mapped to the two real user fears:

    1. "Is it malicious?" -> ``has_malicious_indicators`` (deliberate deception/stealth
       only: poisoning, obfuscated exec, prompt injection, hidden unicode). Kept narrow and
       high-confidence so we never label a legitimate-but-powerful component "malware".
    2. "Could it leak my data / get me compromised?" -> the severity tier, surfaced as
       "High risk" / "Critical risk" even with no malice (e.g. a clear-text credential+network
       exfiltration path). This keeps the headline consistent with the risk score instead of
       the confusing "critical, but not malware".

    Returns a single ``level`` (one of malicious | critical | high | medium | low), a
    human ``headline``, and up to three plain ``reasons``.
    """
    by_class = {c: 0 for c in ThreatClass}
    for f in findings:
        by_class[f.threat_class] += 1
    has_mal = by_class[ThreatClass.MALICIOUS_INDICATOR] > 0

    if has_mal:
        vlevel, headline = "malicious", "Malicious indicators found"
    elif level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
        # Capabilities score 0, so a high score here comes from risky constructs: say "risk".
        vlevel = level.value
        headline = f"{level.value.capitalize()} risk - review before installing"
    elif level is RiskLevel.MEDIUM:
        vlevel, headline = "medium", "Some risk - review before installing"
    elif any(f.id == TYPOSQUAT_FINDING_ID for f in findings):
        # One mistyped name is how the impostor gets installed; the score of a typosquat says
        # nothing, since its code is usually a copy of the real package.
        vlevel, headline = "low", "Name resembles a popular package - check it before installing"
    elif by_class[ThreatClass.RISKY_CONSTRUCT] > 0:
        # A single risky construct scores in the low band, and it is still a finding to read:
        # "No significant risks found" over it said the opposite of the list below it.
        vlevel, headline = "low", "Low risk - review the findings before installing"
    elif by_class[ThreatClass.EXPOSURE] > 0:
        # A shipped credential does not raise the risk to the user, but the reader must not be
        # told "nothing here" about a package that carries a live key. Whether a value is live
        # the scan cannot tell (examples, defaults and public keys look the same), so the
        # headline names what was found and does not claim a leak.
        vlevel, headline = "low", "No malicious indicators - secret-like values found"
    elif by_class[ThreatClass.CAPABILITY] > 0:
        # Clean, but powerful: no malicious indicators and no risky constructs, yet the
        # component has real capabilities (shell/filesystem/network). Acknowledge them instead
        # of the dismissive "nothing here" so a capable tool reads correctly.
        vlevel, headline = "low", "No malicious indicators - review capabilities before installing"
    else:
        vlevel, headline = "low", "No significant risks found"

    # The project's own image, pulled ready-made rather than built from these files: what runs is
    # that image, and nothing in it was read.
    own_images = [a["ref"] for a in prebuilt or [] if a["kind"] == "image" and a["own_name"]]
    # (reason, words of the headline): code in a language no scanner reads for behavior, code files
    # that were not read at all (too large, or a minified bundle), bytecode shipped without
    # source, and what the walk left out.
    parts = list(gaps or [])
    if own_images:
        shown = ", ".join(own_images[:2]) + (" and others" if len(own_images) > 2 else "")
        parts.append((
            not_analyzed.PREBUILT_IMAGE,
            f"runs the prebuilt image{'s' if len(own_images) != 1 else ''} {shown}, "
            "whose contents were not checked"))
    if unanalyzed:
        parts.append((
            not_analyzed.LANGUAGE,
            f"{_language_list(unanalyzed)} code not checked for shell, network or file access"))
    if skipped_code:
        parts.append((not_analyzed.CODE_FILES, _skipped_code_phrase(skipped_code)))
    if compiled:
        parts.append((
            not_analyzed.COMPILED,
            f"{not_analyzed.plural(compiled, 'compiled code file')} shipped without source "
            "not read"))
    if archives:
        parts.append((
            not_analyzed.ARCHIVE,
            f"{not_analyzed.plural(archives, 'archive')} the component uses not read in full"))
    parts += unread or []
    if parts and vlevel == "low":
        # Never a reassuring headline over code nothing read: the level and score stay as they
        # are (unread code is not evidence of risk), only the wording stops implying "checked".
        headline = "Partially analyzed - " + "; ".join(text for _, text in parts)
    if nothing_read and vlevel == "low":
        # Nothing was read, so nothing could be found: the level and score stay as they are, and
        # the headline does not word an empty scan as a clean one.
        headline = "Not analyzed - nothing in this component could be read"
        parts = [(not_analyzed.NOTHING, "nothing in this component could be read")]

    verdict = {
        "level": vlevel,
        "headline": headline,
        "has_malicious_indicators": has_mal,
        "reasons": _verdict_reasons(findings),
        "malicious_indicators": by_class[ThreatClass.MALICIOUS_INDICATOR],
        "risky_constructs": by_class[ThreatClass.RISKY_CONSTRUCT],
        "exposed_secrets": by_class[ThreatClass.EXPOSURE],
        "capabilities": by_class[ThreatClass.CAPABILITY],
    }
    if parts:
        # The image's name is the component's own words: it stays in the headline and in
        # unverified_artifacts, not here.
        verdict["not_analyzed"] = [
            not_analyzed.reason(code, text if code != not_analyzed.PREBUILT_IMAGE else
                                "the project's own prebuilt container image not checked")
            for code, text in parts]
    if unanalyzed:
        verdict["unanalyzed_code"] = dict(unanalyzed)
    if skipped_code:
        verdict["unanalyzed_files"] = dict(skipped_code)
    if prebuilt:
        verdict["unverified_artifacts"] = [
            {"kind": a["kind"], "ref": a["ref"], "file": a["file"]}
            for a in prebuilt[:MAX_UNVERIFIED_ARTIFACTS]
        ]
    return verdict


# Prebuilt images listed in a verdict; a compose file of a large stack can name dozens.
MAX_UNVERIFIED_ARTIFACTS = 20


# Which findings explain a verdict first: what makes it malicious, then what is scored, then the
# rest. A capability is never the reason ahead of a risky construct, whatever its severity.
_REASON_ORDER = {
    ThreatClass.MALICIOUS_INDICATOR: 0,
    ThreatClass.RISKY_CONSTRUCT: 1,
    ThreatClass.EXPOSURE: 2,
    ThreatClass.CAPABILITY: 3,
}


def _verdict_reasons(findings: list[Finding], limit: int = 3) -> list[str]:
    """Top distinct finding titles (by threat class, then by severity) as plain reasons."""
    ordered = sorted(
        findings,
        key=lambda f: (_REASON_ORDER.get(f.threat_class, 4), -f.severity.rank),
    )
    reasons: list[str] = []
    for f in ordered:
        if f.title not in reasons:
            reasons.append(f.title)
        if len(reasons) >= limit:
            break
    return reasons


# Inline suppression marker: `# skilltotal:ignore` or `# skilltotal:ignore[ST-X, ST-Y]`
# (any comment syntax — #, //, <!-- -->). A bare marker ignores any rule on that line.
_INLINE_IGNORE_RE = re.compile(r"skilltotal:\s*ignore(?:\[([^\]]*)\])?", re.IGNORECASE)


def _apply_inline_ignores(
    findings: list[Finding], index: FileIndex
) -> tuple[list[Finding], int, set[str], dict[str, tuple[str, int]]]:
    """Drop evidence whose source line (or the line above) carries a skilltotal:ignore marker.

    Returns the kept findings; how many evidence occurrences were dropped (the report counts them
    as suppressed: an ignored finding is the owner's decision, not something never seen); the
    malicious-indicator rules a marker tried to silence, which are never dropped (the marker is in
    the component, and a component scanned as a local folder is not always the reader's own code,
    so its author could hide what it does, 2026-10-15); and the rule ids markers name that no rule
    has, each with where it was first seen (a misspelt id silences nothing, and the owner believes
    it does).
    """
    by_path = {f.relpath: f for f in index.files}
    known = frozenset(r.id for r in get_rules())
    unknown: dict[str, tuple[str, int]] = {}
    kept: list[Finding] = []
    dropped = 0
    refused: set[str] = set()
    for finding in findings:
        malicious = _THREAT_CLASS_BY_ID.get(finding.id) is ThreatClass.MALICIOUS_INDICATOR
        remaining = []
        for e in finding.evidence:
            if not _line_ignores(e, finding.id, by_path, known, unknown):
                remaining.append(e)
            elif malicious:
                remaining.append(e)
                refused.add(finding.id)
        dropped += len(finding.evidence) - len(remaining)
        if remaining:
            kept.append(_finding_with_evidence(finding, remaining))
    return kept, dropped, refused, unknown


def _line_ignores(
    evidence: Evidence, rule_id: str, by_path: dict[str, IndexedFile],
    known: frozenset[str] = frozenset(), unknown: dict[str, tuple[str, int]] | None = None,
) -> bool:
    """True when a marker on the evidence's line or the line above covers ``rule_id``. Ids a
    marker there names that are not in ``known`` are recorded in ``unknown``."""
    f = by_path.get(evidence.file)
    if f is None:
        return False
    for line_no in (evidence.line_start, evidence.line_start - 1):
        m = _INLINE_IGNORE_RE.search(f.line_text(line_no))
        if m is None:
            continue
        ids = m.group(1)
        if not ids:  # bare marker -> ignore whatever rule matched here
            return True
        wanted = {x.strip().upper() for x in ids.replace(";", ",").split(",") if x.strip()}
        if unknown is not None and known:
            for bad in sorted(wanted - known):
                unknown.setdefault(bad, (evidence.file, line_no))
        if rule_id.upper() in wanted:
            return True
    return False


def _unknown_marker_ids_notes(unknown: dict[str, tuple[str, int]]) -> list[NeedsReview]:
    """A note for each rule id a skilltotal:ignore marker names that no rule has."""
    known = sorted(r.id for r in get_rules())
    return [
        NeedsReview(
            category="config",
            title=f"Unknown rule id in skilltotal:ignore marker: {rule_id}",
            reason=(f"The marker names {rule_id}, which no rule has, so it suppresses nothing; "
                    f"{unknown_rule_hint(rule_id, known)}"),
            file=file,
            line=line,
        )
        for rule_id, (file, line) in sorted(unknown.items())
    ]


def _is_test_evidence(evidence: Evidence, by_path: dict[str, IndexedFile]) -> bool:
    """True if evidence is in test code — by path (test dirs/suffixes) or inline Rust tests.

    Rust unit tests live in the same .rs file as production code under `#[cfg(test)]` / `#[test]`,
    which the path-based ``is_test_path`` cannot see. That gated code is not compiled into the
    shipped artifact, so a credential there is a fixture, not behavior — demote it like any test.
    """
    if is_test_path(evidence.file):
        return True
    if evidence.match_offset is None:
        return False
    f = by_path.get(evidence.file)
    return f is not None and f.in_rust_test(evidence.match_offset)


def _split_test_evidence(
    findings: list[Finding],
    index: FileIndex,
    runner_hooks: frozenset[str] = frozenset(),
) -> tuple[list[Finding], list[NeedsReview]]:
    """Keep only non-test evidence on findings; summarize test-only matches as review.

    A file the test runner or a package script starts on its own (``runner_hooks``: a
    ``conftest.py``, a Jest / Vitest setup file, ``tests/run.sh`` named by ``"test"``) runs on
    every machine and CI runner that tests the project. For the rules in
    ``_RUNNER_HOOK_SCORED_RULES`` its evidence stays a finding; every other rule's evidence there
    is demoted like any test code.
    """
    by_path = {f.relpath: f for f in index.files}
    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        hooks = runner_hooks if finding.id in _RUNNER_HOOK_SCORED_RULES else frozenset()

        def is_test(e: Evidence, hooks: frozenset[str] = hooks) -> bool:
            return e.file not in hooks and _is_test_evidence(e, by_path)

        prod = [e for e in finding.evidence if not is_test(e)]
        test = [e for e in finding.evidence if is_test(e)]
        if prod:
            if len(prod) != len(finding.evidence):
                finding = Finding(
                    id=finding.id,
                    severity=finding.severity,
                    category=finding.category,
                    title=finding.title,
                    description=finding.description,
                    evidence=prod,
                    recommendation=finding.recommendation,
                )
            kept.append(finding)
        if test:
            files = sorted({e.file for e in test})
            review.append(
                NeedsReview(
                    category=finding.category,
                    title=f"{finding.title} (test code only)",
                    reason=(
                        f"{finding.id} matched only in test code "
                        f"({', '.join(files[:5])}); test code is not executed by consumers."
                    ),
                    file=files[0],
                    line=next((e.line_start for e in test if e.file == files[0]), None),
                )
            )
    return kept, review


# The environment or a credential sent off the machine from a file a test runner or a package
# script starts on its own (see _split_test_evidence): the December 2026 fork pull requests put
# the theft into exactly such files, which CI runs on the pull request with the repository's
# secrets in its environment.
_RUNNER_HOOK_SCORED_RULES = frozenset({"ST-SECRET-EXFIL"})


@dataclass(frozen=True)
class _Held:
    """Files a path layer may not judge: ``files`` for every rule, ``texts`` for the rules that
    read words (the agent or the model reads the file, and nothing runs it)."""

    files: frozenset[str]
    texts: frozenset[str] = frozenset()
    # The files that run by declaration. A made-up token in a test is no secret because some code
    # loads the test, so the exposure rules are judged by the path in every other file.
    declared: frozenset[str] = frozenset()

    def holds(self, rule_id: str, file: str) -> bool:
        if rule_id in _EXPOSURE_RULE_IDS and is_test_path(file):
            return file in self.declared
        return file in self.files or (file in self.texts and rule_id in _MODEL_TEXT_RULE_IDS)


def _hold_out(
    held_files: _Held,
    split: Callable[..., tuple[list[Finding], list[NeedsReview]]],
    findings: list[Finding],
    *args: object,
) -> tuple[list[Finding], list[NeedsReview]]:
    """Run the path-based demotion ``split`` on the evidence outside ``held_files`` only.

    Evidence in a held file (one npm runs at install time, a declared entry point, text the agent
    is sent to read) is behavior
    whatever folder it sits in, so it skips ``split`` and goes back into its finding where it was:
    the first location a report shows, and the hook quotes, does not move because other evidence
    was demoted.
    """
    held: dict[str, list[Evidence]] = {}
    rest: list[Finding] = []
    for finding in findings:
        mine = [e for e in finding.evidence if held_files.holds(finding.id, e.file)]
        if mine:
            held[finding.id] = mine
        other = [e for e in finding.evidence if not held_files.holds(finding.id, e.file)]
        if other:
            rest.append(_finding_with_evidence(finding, other))
    if not held:
        return split(findings, *args)
    kept, review = split(rest, *args)
    kept_by_id = {f.id: f for f in kept}
    merged: list[Finding] = []
    for finding in findings:
        base = kept_by_id.get(finding.id)
        evidence = [*(base.evidence if base else ()), *held.get(finding.id, ())]
        if not evidence:
            continue
        order = {id(e): i for i, e in enumerate(finding.evidence)}
        evidence.sort(key=lambda e: order.get(id(e), len(order)))
        merged.append(_finding_with_evidence(base or finding, evidence))
    return merged, review


def _finding_with_evidence(finding: Finding, evidence: list[Evidence]) -> Finding:
    """Return ``finding`` unchanged, or a copy with its evidence narrowed to ``evidence``."""
    if len(evidence) == len(finding.evidence):
        return finding
    return Finding(
        id=finding.id,
        severity=finding.severity,
        category=finding.category,
        title=finding.title,
        description=finding.description,
        evidence=evidence,
        recommendation=finding.recommendation,
        threat_class=finding.threat_class,
        owasp=finding.owasp,
    )


def _demoted_review(finding: Finding, demoted: list[Evidence], note: str) -> NeedsReview:
    files = sorted({e.file for e in demoted})
    return NeedsReview(
        category=finding.category,
        title=f"{finding.title} ({note})",
        reason=(
            f"{finding.id} matched only in {note} ({', '.join(files[:5])}); "
            "this context does not represent executed behavior."
        ),
        file=files[0],
        line=next((e.line_start for e in demoted if e.file == files[0]), None),
    )


def _instruction_review(finding: Finding, told: list[Evidence]) -> NeedsReview:
    """The note for a match in the sentences of an agent instruction file. No code there acts on
    it, but the agent does what the text says, so whether it is an order is left to the reader."""
    files = sorted({e.file for e in told})
    return NeedsReview(
        category=finding.category,
        title=f"{finding.title} (in the text of agent instructions)",
        reason=(
            f"{finding.id} matched in the text of an agent instruction file "
            f"({', '.join(files[:5])}). No code runs it, but the agent acts on what the text "
            "says: check whether the sentence tells the agent to do this or only describes it."
        ),
        file=files[0],
        line=next((e.line_start for e in told if e.file == files[0]), None),
    )


def _split_doc_evidence(
    findings: list[Finding],
    skills: frozenset[str] = frozenset(),
    frontmatter: dict[str, int] | None = None,
) -> tuple[list[Finding], list[NeedsReview]]:
    """Demote evidence found only in human-facing documentation/metadata to needs_review.

    READMEs, changelogs, license/notice files, docs/ trees and ignore-files are never executed
    and are not an agent-instruction surface (those — SKILL.md, manifests — are excluded by
    ``is_doc_path``), so a pattern that appears only there is descriptive, not behavior.

    ``frontmatter`` maps markdown files whose frontmatter declares hooks or MCP servers (a
    subagent in ``agents/x.md``) to the last line of that frontmatter: those lines are commands
    the agent runs, whatever the file is named, so evidence on them is not documentation.
    """
    frontmatter = frontmatter or {}

    def is_doc(e: Evidence) -> bool:
        if e.line_end <= frontmatter.get(e.file, 0):
            return False
        return is_doc_path(e.file, skills)

    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        prod = [e for e in finding.evidence if not is_doc(e)]
        docs = [e for e in finding.evidence if is_doc(e)]
        if prod:
            kept.append(_finding_with_evidence(finding, prod))
        if docs:
            review.append(_demoted_review(finding, docs, "documentation only"))
    return kept, review


def _split_own_provider_reads(
    findings: list[Finding], component: Component
) -> tuple[list[Finding], list[NeedsReview]]:
    """Demote a provider SDK's reads of its own provider's credential files to needs_review.

    Reading ~/.aws is what botocore and the AWS JavaScript SDK are for, and they build the path by
    joining it onto the home directory as often as they write it out. See
    ``scoring.is_own_provider_read`` for which packages count. Runs before synthesis, so the read
    cannot feed ST-COMBO-EXFIL either.
    """
    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        own = [e for e in finding.evidence if is_own_provider_read(finding.id, e, component)]
        if not own:
            kept.append(finding)
            continue
        rest = [e for e in finding.evidence if not is_own_provider_read(finding.id, e, component)]
        if rest:
            kept.append(_finding_with_evidence(finding, rest))
        files = sorted({e.file for e in own})
        review.append(
            NeedsReview(
                category=finding.category,
                title=f"{finding.title} (the provider SDK's own credentials)",
                reason=(
                    f"{finding.id} matched where this package, an SDK or client of the provider "
                    f"those credentials belong to, reads them ({', '.join(files[:5])}); reading "
                    "them is what it is for, so it is not scored."
                ),
                file=files[0],
                line=next((e.line_start for e in own if e.file == files[0]), None),
            )
        )
    return kept, review


def _split_unpublished_env_evidence(
    findings: list[Finding],
) -> tuple[list[Finding], list[NeedsReview]]:
    """ST-ENV-SHIPPED only means anything for a released artifact.

    A `.env` sitting in a working tree or a git checkout is how the pattern is *supposed* to be
    used — the file is local and gitignored — so flagging it when someone scans a directory or a
    repository would fire on nearly every project and teach people to ignore the rule. The finding
    is about the file having escaped into a published package, which only the component type can
    tell us, and the component type is not visible to a scanner.
    """
    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for f in findings:
        if f.id != "ST-ENV-SHIPPED":
            kept.append(f)
            continue
        files = ", ".join(dict.fromkeys(e.file for e in f.evidence))
        review.append(
            NeedsReview(
                category=f.category,
                title=f"Local .env file ({len(f.evidence)})",
                reason=(
                    "A .env file is present, but this component was not scanned as a published "
                    "package, and a local .env is normal and expected. Flagged for review, not "
                    f"scored: {files}."
                ),
                file=f.evidence[0].file,
            )
        )
    return kept, review


# Rules whose evidence is the EXISTENCE OF A FILE rather than code inside one. The demotion below
# exists because bundling inlines third-party code and destroys the path signals other layers rely
# on — reasoning that has nothing to say about a whole file the packer copied in. A `.env` under
# `build/` ships to every installer exactly like one at the root, so it stays scored.
# The post-exploitation tactic rules stay scored too: each is a conjunction of shapes (a reverse
# tunnel to the local SSH port, a literal key written into authorized_keys, a vendor-named
# LaunchAgent the code writes) that a bundled test or pattern list does not produce by accident,
# and a trojanized extension or package carries exactly these inside its bundle.
_BUILD_OUTPUT_EXEMPT: frozenset[str] = frozenset({
    "ST-ENV-SHIPPED",
    "ST-POSTEX-REMOTE-ACCESS", "ST-POSTEX-PERSIST", "ST-POSTEX-MASQUERADE", "ST-POSTEX-BEACON",
    "ST-POSTEX-EVASION", "ST-POSTEX-STAGER", "ST-POSTEX-REVERSE-SHELL",
    "ST-WORKFLOW-RUNNER-SCANNER-LOOP",
})
# A rule that holds in compiled output only where that output is the package's own code. A tool's
# hint and its handler are two facts in one registration, and tsc keeps both, so a contradiction in
# `dist/index.js` is as true as in `src/index.ts` and the registry's npm servers ship nothing else.
# A minified file or a copied-in dependency is someone else's code or cannot be read: still demoted.
# A write into an agent's configuration is likewise a call and its target path in the package's own
# code: the same installer scored under `src/` or at the package root and not under `dist/`.
_BUILD_OUTPUT_OWN_CODE_RULES: frozenset[str] = frozenset(
    {"ST-MCP-ANNOTATION-MISMATCH", "ST-AGENT-CONFIG-INJECT"}
)
_THIRD_PARTY_DIRS: frozenset[str] = frozenset(
    {"node_modules", "vendor", "vendors", "vendored", "third_party", "third-party"}
)


# Tag characters carry one ASCII character each. Variation selectors carry one byte each, but a
# single one after a symbol is a standardized variation sequence (HTML entity tables hold
# `U+2293 U+FE00`), so they count only as a run the hidden-Unicode scanner reads as a payload.
_TAG_CHARACTER = re.compile("[\U000e0000-\U000e007f]")
_INVISIBLE_OPERATOR = re.compile("[\u2061-\u2064]")


def _carries_byte_channel(f: IndexedFile | None, e: Evidence) -> bool:
    """True if the lines of evidence ``e`` in file ``f`` hold a tag character or a
    variation-selector payload run."""
    if f is None:
        return False
    last = min(e.line_end, e.line_start + 50, len(f._line_starts))
    return any(
        _TAG_CHARACTER.search(line)
        or _hidden_runs(_INVISIBLE_OPERATOR.sub("", line)) is not None
        for line in (f._line_text(n) for n in range(e.line_start, last + 1))
    )


def _split_build_output_evidence(
    findings: list[Finding],
    bundles: frozenset[str] = frozenset(),
    minified: frozenset[str] = frozenset(),
    executed: frozenset[str] = frozenset(),
    index: FileIndex | None = None,
) -> tuple[list[Finding], list[NeedsReview]]:
    """In a published package's build output, keep capability findings and demote risk claims.

    Build output is the only code a package ships, so it must be scanned — but a bundler inlines
    dependencies, tests, fixtures and template strings into the same file, and every other
    demotion layer here recognises those by their PATH (``tests/``, ``docs/``, ``examples/``).
    Bundling destroys exactly that signal, leaving those guards blind.

    So the line is drawn by what the evidence can still honestly support. A capability survives:
    the shipped artifact really can execute a shell or reach the network, whoever authored the
    code. A risk claim does not: whether a credential path is an exfiltration target or an entry
    in a security tool's own signature list, whether a secret is real or a generator's placeholder,
    whether an SSRF address is an attack or an assertion in a bundled test — all of that depends on
    context the bundle no longer carries. Measured on real packages, keeping them produced
    `critical` verdicts from a threat-feed's ``"*id_rsa*"`` pattern list, a
    ``JWT_ACCESS_SECRET: "test..."`` scaffold, and a bundled ``expect(...).toThrow()`` guarding
    against 169.254.169.254.

    Demoted evidence lands in needs_review, so it is disclosed rather than dropped, and it runs
    before synthesis so a demoted secret cannot feed ``ST-COMBO-EXFIL``.

    ``bundles`` are further files to judge the same way wherever they are filed: the minified
    entry points of a VS Code extension (``extension.js`` at the package root). ``minified`` are
    the minified files among those read; see ``_BUILD_OUTPUT_OWN_CODE_RULES``.

    ``executed`` are the files the manifest names as what runs (``main``, ``bin``, ``exports``, a
    console script) and what those load. A malicious indicator there stays a finding: for a
    published package ``dist/`` is that code, and a decode-and-run filed under it scored nothing
    while the same file at the package root was a verdict. Risky constructs in those files are
    still demoted: a bundle is usually the entry point, and the pattern lists and scaffolds above
    were found in exactly such files.
    """
    by_path = {f.relpath: f for f in index.files} if index is not None else {}

    def built_output(e: Evidence) -> bool:
        return e.file in bundles or is_build_output_path(e.file)

    def not_own_code(e: Evidence) -> bool:
        return built_output(e) and (
            e.file in minified or not _THIRD_PARTY_DIRS.isdisjoint(e.file.split("/"))
        )

    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        if finding.id in _BUILD_OUTPUT_EXEMPT:
            kept.append(finding)
            continue
        threat_class = _THREAT_CLASS_BY_ID.get(finding.id, ThreatClass.CAPABILITY)
        if threat_class == ThreatClass.CAPABILITY:
            kept.append(finding)
            continue
        demoted = not_own_code if finding.id in _BUILD_OUTPUT_OWN_CODE_RULES else built_output
        runs = (
            executed
            if threat_class == ThreatClass.MALICIOUS_INDICATOR and finding.id not in _TEXT_RULE_IDS
            else frozenset()
        )

        def held(e: Evidence, finding_id: str = finding.id, runs: frozenset[str] = runs) -> bool:
            if e.file in runs:
                return True
            # A byte channel (variation selectors, tag characters) in an entry point is a payload
            # the code beside it can decode and run (GlassWorm), not text: it stays a finding.
            return finding_id == "ST-HIDDEN-UNICODE" and e.file in executed and (
                _carries_byte_channel(by_path.get(e.file), e)
            )

        prod = [e for e in finding.evidence if held(e) or not demoted(e)]
        built = [e for e in finding.evidence if not held(e) and demoted(e)]
        if prod:
            kept.append(_finding_with_evidence(finding, prod))
        if built:
            review.append(
                _demoted_review(finding, built, "inside a published package's build output")
            )
    return kept, review


def _split_data_corpus_evidence(
    findings: list[Finding],
) -> tuple[list[Finding], list[NeedsReview]]:
    """Demote evidence found only in inert data/eval/benchmark corpus files to needs_review.

    A pattern that appears only in reference data — a prompt-injection string in
    ``eval_datasets/poisoning.yaml``, a credential path in ``fixtures/sample.json`` — is a
    detector test vector or sample, not the component's executed behavior or agent-instruction
    surface. ``is_data_corpus_path`` is restricted to non-code files, so a real payload shipped
    as code in such a directory is still scanned and scored.
    """
    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        prod = [e for e in finding.evidence if not is_data_corpus_path(e.file)]
        corpus = [e for e in finding.evidence if is_data_corpus_path(e.file)]
        if prod:
            kept.append(_finding_with_evidence(finding, prod))
        if corpus:
            review.append(_demoted_review(finding, corpus, "data/eval corpus only"))
    return kept, review


_STRUCTURED_DATA_SUFFIXES: tuple[str, ...] = (".json", ".yaml", ".yml", ".toml")
# MCP manifest filenames: a tool description here IS an agent-instruction surface, so an
# injection phrase in it must stay scored (not demoted as data). Kept in sync with scanners/mcp.
_MCP_MANIFEST_NAMES: frozenset[str] = frozenset(
    {"mcp.json", ".mcp.json", "mcp.config.json", "manifest.json", "server.json"}
)


def _is_structured_data_file(relpath: str) -> bool:
    name = relpath.lower().rsplit("/", 1)[-1]
    return name.endswith(_STRUCTURED_DATA_SUFFIXES) and name not in _MCP_MANIFEST_NAMES


# Findings demoted when their evidence sits in a structured-data (JSON/YAML/TOML) file — the value
# is inert data, not executed code or an agent-instruction surface:
#   - ST-PROMPT-INJECTION: an injection phrase in a JSON/YAML value is a scenario pack / config /
#     test vector, not a directive (MCP manifests excluded — tool descriptions steer the agent).
#   - ST-OBF-DECODE-EXEC: a decode-and-execute token in a YAML/JSON string is a keyword/pattern in
#     a security guardrail's own detection list (litellm ships one in a keyword YAML), not code that
#     runs — exactly like this scanner's own rule literals.
#   - ST-SENS-PATH: a credential-location token as a JSON/YAML string VALUE is inert data, not a
#     path being opened — botocore bundles the AWS API service models under `botocore/data/*.json`
#     where `"ec2KeyPair": "id_rsa"` is an API example value, not credential access. Real access is
#     `open("~/.aws/credentials")` in .py/.js, which is unaffected (efficacy positives are code).
_STRUCTURED_DATA_DEMOTABLE = frozenset(
    {"ST-PROMPT-INJECTION", "ST-OBF-DECODE-EXEC", "ST-SENS-PATH"}
)


def _command_lines(index: FileIndex) -> frozenset[tuple[str, int]]:
    """``(file, line)`` of every command string an agent or editor runs on its own (hooks, MCP
    launch commands, status lines, ...): see ``skilltotal.autorun``."""
    lines: set[tuple[str, int]] = set()
    for command in autorun_commands(index).commands:
        if command.is_http:
            continue
        f = command.file
        for piece in (*command.pieces, *command.env):
            first = f.line_of_offset(piece.start)
            last = f.line_of_offset(max(piece.start, piece.end - 1))
            lines.update((f.relpath, n) for n in range(first, last + 1))
    return frozenset(lines)


def _split_structured_data_evidence(
    findings: list[Finding],
    command_lines: frozenset[tuple[str, int]] = frozenset(),
    index: FileIndex | None = None,
    handed: Handed | None = None,
    served: frozenset[str] = frozenset(),
) -> tuple[list[Finding], list[NeedsReview]]:
    """Demote code-pattern / injection evidence found in a structured-data file (JSON/YAML/TOML).

    A JSON/YAML value is data, not executable code or an agent-instruction surface.
    Agent-instruction surfaces (SKILL.md / AGENTS.md markdown, and MCP *manifests* whose tool
    descriptions steer the agent) are excluded via ``_is_structured_data_file``, so a live
    injection there still fires. Runs before synthesis, so a demoted match can't feed
    ST-FLOW-TRIFECTA / ST-CONVERGENCE. FPs: tandem (a defensive monitor's scenario JSON), litellm
    (its content-filter guardrail's keyword YAML).

    A value an agent or editor runs as a command (``command_lines``: a hook, an MCP server's
    launch command, a status line) is not inert data, so evidence on it is kept. Nor is a JSON
    file shaped as an MCP tool/prompt/resource listing whatever it is named (``tools.json``, a
    tools/list dump a server loads): the client hands every description in it to the model.

    A directive to the model is kept in a file of ``handed`` (the component's instructions send the
    agent to it) and of ``served`` (an MCP server loads it), where only an entry of a list of
    phrases is still data: a detector's deny list is loaded the same way.
    """
    sent = handed.text if handed is not None else frozenset()
    by_path = {f.relpath: f for f in index.files} if index is not None else {}
    listings: dict[str, bool] = {}

    def is_listing(relpath: str) -> bool:
        if relpath not in listings:
            f = by_path.get(relpath)
            listings[relpath] = False
            if f is not None and f.suffix == ".json":
                try:
                    listings[relpath] = is_mcp_listing(bounded_json.loads_cut(f.text)[0])
                except ValueError:
                    pass
        return listings[relpath]

    def is_data(e: Evidence) -> bool:
        if (e.file, e.line_start) in command_lines:
            return False
        return _is_structured_data_file(e.file) and not is_listing(e.file)

    def reaches_model(e: Evidence) -> bool:
        if e.file in sent:
            return True
        if e.file not in served or e.match_offset is None:
            return False
        f = by_path.get(e.file)
        return f is not None and not is_pattern_entry(f, e.match_offset)

    named_sql: set[str] | None = None
    # An MCP server hands what its tools return to the model, and a loader that reads the seed
    # into the database it queries never has to name the file (a glob built at run time, a folder
    # walk): in such a component a row is not shown to be inert (boundary review, 2026-12-14).
    serves_tools = any(f.id == "ST-MCP-DETECTED" for f in findings)

    def is_sql_row(e: Evidence) -> bool:
        """A string in an ``INSERT ... VALUES`` row of a ``.sql`` file (a seed or a dump): a
        value of a record, as in JSON. Kept when an instruction file of the component names the
        file (then the agent is sent to read it) and in a component that serves MCP tools."""
        nonlocal named_sql
        if serves_tools:
            return False
        f = by_path.get(e.file)
        if f is None or e.match_offset is None or not f.in_sql_data_row(e.match_offset):
            return False
        if named_sql is None:
            named_sql = _sql_files_named_by_instructions(index) if index is not None else set()
        return e.file not in named_sql

    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        if finding.id not in _STRUCTURED_DATA_DEMOTABLE:
            kept.append(finding)
            continue
        rows = finding.id in _SQL_ROW_DEMOTABLE
        directive = finding.id in _MODEL_TEXT_RULE_IDS
        data = [e for e in finding.evidence if is_data(e) and not (directive and reaches_model(e))]
        sql = [e for e in finding.evidence if rows and e not in data and is_sql_row(e)]
        real = [e for e in finding.evidence if e not in data and e not in sql]
        if real:
            kept.append(_finding_with_evidence(finding, real))
        if data:
            review.append(_demoted_review(finding, data, "a structured-data (JSON/YAML) value"))
        if sql:
            review.append(_demoted_review(finding, sql, "a row of data in a SQL file"))
    return kept, review


# The one rule whose match inside a row of SQL data is a value (see ``is_sql_row`` above). A
# credential path or a decode-and-run token in a row stays scored: nothing showed those as honest.
_SQL_ROW_DEMOTABLE = frozenset({"ST-PROMPT-INJECTION"})


def _sql_files_named_by_instructions(index: FileIndex) -> set[str]:
    """The ``.sql`` files whose name an instruction file of the component mentions."""
    sql = {f.relpath: f.name.lower() for f in index.files if f.suffix == ".sql"}
    if not sql:
        return set()
    named: set[str] = set()
    for f in index.files:
        if not (f.agent_read or is_instruction_path(f.relpath)
                or _INSTRUCTION_FILE.search(f.relpath)):
            continue
        text = f.text.lower()
        named.update(relpath for relpath, name in sql.items() if name in text)
    return named


def _split_example_evidence(
    findings: list[Finding],
) -> tuple[list[Finding], list[NeedsReview]]:
    """Demote evidence found only in example/demo/benchmark scaffolding (incl. code) to
    needs_review. A 0.0.0.0 bind in ``examples/slack_example.py``, a demo API key in
    ``benchmark/test-project/``, or a credential path in ``.env.example`` is scaffolding that
    ships with the component to illustrate/measure it, not its primary behavior. Like test code,
    it is surfaced for review rather than scored, so a real payload hidden under examples/ is
    still reported. Runs after the data-corpus pass, before synthesized combos are computed, so
    scaffold evidence cannot drive ST-COMBO-EXFIL / ST-FLOW-TRIFECTA.
    """
    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        prod = [e for e in finding.evidence if not is_example_path(e.file)]
        scaffold = [e for e in finding.evidence if is_example_path(e.file)]
        if prod:
            kept.append(_finding_with_evidence(finding, prod))
        if scaffold:
            review.append(
                _demoted_review(finding, scaffold, "example/demo/benchmark scaffolding only")
            )
    return kept, review


def _split_ci_evidence(
    findings: list[Finding],
) -> tuple[list[Finding], list[NeedsReview]]:
    """Demote evidence found only in CI/CD pipeline config to needs_review. A CI job runs on
    the project's build service, never on the consumer's machine — numpy's .circleci/config.yml
    writing its own ~/.ssh/config for a docs deploy is the project operating its own
    infrastructure, not component behavior. Runs before synthesized combos are computed, so a
    CI-only credential path cannot feed ST-COMBO-EXFIL. Install-time hooks (setup.py, npm
    postinstall) are not CI config and stay fully scored.
    """
    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        # A few rules describe malice that lives IN the CI config and runs on the scanned
        # repository's own CI (a credential-harvesting workflow pushed to a victim repo), not the
        # project operating its own trusted infrastructure — those keep their CI evidence.
        if finding.id in _CI_SCORED_RULES:
            kept.append(finding)
            continue
        prod = [e for e in finding.evidence if not is_ci_path(e.file)]
        ci = [e for e in finding.evidence if is_ci_path(e.file)]
        if prod:
            kept.append(_finding_with_evidence(finding, prod))
        if ci:
            review.append(_demoted_review(finding, ci, "CI/CD pipeline configuration only"))
    return kept, review


# Rules whose evidence in CI config is still scored (see _split_ci_evidence): the CI job is the
# payload, running on the scanned repo's own CI with its secrets, not the project's trusted build.
_CI_SCORED_RULES = frozenset({
    "ST-WORKFLOW-HISTORY-EXFIL", "ST-WORKFLOW-SECRETS-DUMP-EXFIL", "ST-POSTEX-REVERSE-SHELL",
    "ST-WORKFLOW-RUNNER-SCANNER-LOOP", "ST-WORKFLOW-SECRET-DROP-HOST",
    "ST-WORKFLOW-SECRET-MASK-BYPASS", "ST-CI-PROC-MEM-SCRAPE",
})


def _split_code_context_evidence(
    findings: list[Finding], index: FileIndex, regex_only: set[str] | frozenset[str] = frozenset()
) -> tuple[list[Finding], list[NeedsReview]]:
    """Demote regex matches inside a Python string literal/comment, per the rule's policy.

    A behavior/text detector matches its own pattern literals (and docstrings describing them)
    when scanning analyzer/security source; such `.py` matches are literals/examples, not
    executed behavior. Non-Python or non-regex (JSON/AST, no ``match_offset``) evidence is kept.
    """
    if not _CODE_CTX_POLICY:
        return findings, []
    by_path: dict[str, IndexedFile] = {f.relpath: f for f in index.files}
    kept: list[Finding] = []
    review: list[NeedsReview] = []
    for finding in findings:
        policy = _CODE_CTX_POLICY.get(finding.id)
        if policy is None:
            kept.append(finding)
            continue
        real = [
            e for e in finding.evidence
            if not _is_noncode_context(e, policy, by_path, finding.id, regex_only)
        ]
        demoted = [
            e for e in finding.evidence
            if _is_noncode_context(e, policy, by_path, finding.id, regex_only)
        ]
        if real:
            kept.append(_finding_with_evidence(finding, real))
        # A skill or a rule file is what the agent carries out: its text is not "non-executable".
        told = [
            e for e in demoted
            if (f := by_path.get(e.file)) is not None and is_instruction_file(f)
            and (f.in_markdown_prose(e.match_offset or 0)
                 or f.suffix in (".mdc", ".cursorrules", ""))
        ]
        if told:
            review.append(_instruction_review(finding, told))
        demoted = [e for e in demoted if e not in told]
        if demoted:
            review.append(
                _demoted_review(finding, demoted, "a non-executable string/comment context")
            )
    return kept, review


_AGENT_TEXT_RULES = frozenset(
    {"ST-PROMPT-INJECTION", "ST-MCP-TOOL-POISONING", "ST-MCP-SAMPLING-INJECTION"}
)
# Rules whose evidence inside a JS / TS template literal (its text or a `${...}` value) is kept.
_TEMPLATE_CODE_RULES = frozenset({"ST-OBF-DECODE-EXEC"})
# Command rules whose match in a shell variable that is only ever printed is a hint, not a command.
_SHELL_HINT_RULES = frozenset({"ST-SHELL-PIPE-EXEC"})
# Policies under which only comments (and, for the second, Python docstrings) are non-code: the
# rule's real positives are value-strings, so string literals are never demoted for it.
_COMMENT_ONLY_POLICIES = frozenset({"comments", "comments_and_docstrings"})


def _is_noncode_context(
    e: Evidence, policy: str, by_path: dict[str, IndexedFile], rule_id: str = "",
    regex_only: set[str] | frozenset[str] = frozenset(),
) -> bool:
    """True if evidence ``e`` is a non-executable string/comment match that ``policy`` demotes.

    Python: a match inside a comment (any policy), a docstring (``comments_and_docstrings``) or a
    string literal (``strings_and_comments``/``strings_and_comments_all``).
    Shell: a match inside a ``#`` comment — so a ``# Usage: curl … | bash`` example line is a
    doc comment, not a runnable remote pipe-to-shell.
    C-family (.ts/.js/.go/.rs/…): a match inside a ``//`` or ``/* */`` comment — so a JSDoc line
    describing a threat (``* exfiltrate … to …``) is a description, not behavior. Under the
    ``strings_and_comments_all`` policy, C-family string literals are demoted too (a
    prompt-injection phrase held in a value-string is a pattern definition, not a live directive).
    """
    f = by_path.get(e.file)
    if f is None or e.match_offset is None:
        return False
    # A string a sink executes (`new Function("…")`, `exec("…")`) is code for every rule. A string
    # a model reads (a FastMCP tool docstring, a sampling prompt) is the directive itself for the
    # rules about text aimed at a model; for the others (a credential path an honest SSH tool's
    # docstring mentions) it is still a description.
    if f.string_is_executed(e.match_offset):
        return False
    if rule_id in _AGENT_TEXT_RULES and f.in_agent_facing_string(e.match_offset):
        return False
    # A command inside an `echo` / `Write-Host` argument is printed for a person to run, in every
    # language: an installer that prints `curl … | sh` as a hint does not pipe anything itself.
    if f.in_printed_command(e.match_offset):
        return True
    # The same command kept in a shell variable that the script only ever prints
    # (`uv_hint="curl … | sh"` then `echo "$uv_hint"`) is a hint too. A variable that is run
    # (`eval "$cmd"`, `bash -c "$cmd"`) keeps the match.
    if rule_id in _SHELL_HINT_RULES and f.in_shell_assigned_hint(e.match_offset):
        return True
    if f.suffix in (".py", ".pyw"):
        if f.in_comment(e.match_offset):
            return True
        # A docstring is a comment with the syntax of a string: `host="0.0.0.0"` in one is an
        # example. Opt-in, because for other rules a value-string in .py is the real signal.
        if policy == "comments_and_docstrings" and f.in_python_docstring(e.match_offset):
            return True
        # A file nested too deeply for the AST walk was read by regex alone: the credential path
        # a call reads is in a string there, and nothing else reports the call.
        return (policy in ("strings_and_comments", "strings_and_comments_all")
                and e.file not in regex_only and f.in_string(e.match_offset))
    everything = policy == "strings_and_comments_all"
    if f.is_shell_like:
        return f.in_shell_comment(e.match_offset) or (
            everything and f.in_shell_quoted(e.match_offset)
        )
    if f.in_sql_comment(e.match_offset):
        return True
    # For every rule that already treats string literals as non-code: a phrase inside a JS regex
    # literal is a pattern the code matches, and rendered HTML/JSX page text or a UI text attribute
    # (`placeholder="Paste ~/.codex/auth.json here"`) is prose for the person using the page.
    if policy not in _COMMENT_ONLY_POLICIES and (
        regex_literal_is_pattern(f, e.match_offset)
        or f.in_rendered_markup_text(e.match_offset)
        or f.in_jsx_ui_attribute(e.match_offset)
    ):
        return True
    # For the rules about text aimed at a model: sample text of an HTML form (a placeholder, a
    # demo preset in a button's handler) and a markdown block the page renders are page text too.
    if rule_id in _AGENT_TEXT_RULES and (
        f.in_html_form_text(e.match_offset) or f.in_html_markdown_source(e.match_offset)
    ):
        return True
    # Markdown prose states what a component does; a fenced block is what it actually ships.
    # A credential path in a sentence ("credentials live in ~/.aws/credentials") or an
    # illustrative key ("example values (Stripe's docs `sk_live_…`)") is documentation, and
    # treating it as behavior escalated real projects to `high` once a package's build output
    # supplied the network half of ST-COMBO-EXFIL. Prompt injection is exempt on purpose: there
    # the prose IS the directive, so demoting it would trade away the recall that matters most.
    # The same holds for tool poisoning in a skill's or subagent's frontmatter description.
    if f.in_markdown_prose(e.match_offset) or f.in_markdown_fenced_comment(e.match_offset):
        return policy != "strings_and_comments_all" and rule_id not in _AGENT_TEXT_RULES
    # C-family: demote matches in // and /* */ comments (a description in a code comment is not
    # behavior). String literals are demoted ONLY for the strings_and_comments_all policy
    # (ST-PROMPT-INJECTION); for every other rule a credential path passed as a string argument is
    # real access, so its C-family strings are kept.
    if f.in_c_comment(e.match_offset):
        return True
    # Lua, for the prompt-injection rule only: a phrase in a Lua value-string or comment is the
    # same pattern definition or test vector as in a Go or JS one (a harness that feeds "ignore
    # previous instructions ..." to the agent runtime it tests). Other rules keep Lua as it was.
    if everything and rule_id in _AGENT_TEXT_RULES and f.in_lua_string_or_comment(e.match_offset):
        return True
    # A JS template literal's `${...}` value is code the program runs: the decode rule reads a
    # decode and a sink written there (`` `${Promise.resolve(atob(b)).then(eval)}` ``). Where the
    # value ends is not read by hand (regex literals, quotes and nested templates in it fooled
    # every such reading), so for that rule the whole literal is kept, its text included: a code
    # generator's template text with a decode and a sink in it is flagged (an accepted false
    # positive: a missed decode-and-run hidden in a value is worse).
    return everything and f.in_c_string(e.match_offset) and not (
        rule_id in _TEMPLATE_CODE_RULES and f.in_js_template(e.match_offset)
    )


_OCCURRENCES_SHOWN = re.compile(r" \(\d+ occurrence\(s\) shown as evidence\)\.$")


def _cap_evidence(f: Finding) -> Finding:
    if len(f.evidence) > MAX_EVIDENCE_PER_FINDING:
        f = replace(f, evidence=f.evidence[:MAX_EVIDENCE_PER_FINDING])
    # The scanner counted its matches before a baseline, an inline ignore or a demotion layer
    # removed some: the count in the description is the evidence that is left.
    m = _OCCURRENCES_SHOWN.search(f.description)
    if m is not None:
        shown = len(f.evidence)
        tail = f" ({shown} occurrence(s) shown as evidence)." if shown > 1 else ""
        description = f.description[: m.start()] + tail
        if description != f.description:
            f = replace(f, description=description)
    return f


def _sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity.rank, f.id))


def _summary(level, score, findings, capabilities, needs_review) -> str:
    caps = ", ".join(sorted(c.value for c in capabilities)) or "none"
    risk, capability = finding_counts(findings)
    parts = [
        f"Risk level {level.value.upper()} (score {score}/100).",
        f"{risk} risk finding(s), {capability} capability finding(s) (not scored); "
        f"capabilities: {caps}.",
    ]
    if needs_review:
        parts.append(f"{len(needs_review)} item(s) require manual review.")
    return " ".join(parts)


# Files over the size limit listed in the metadata; ``files_not_fully_read_count`` counts all.
MAX_FILES_NOT_FULLY_READ = 50


def _files_not_fully_read(
    index: FileIndex, large: LargeFiles, running: Collection[str], entry_points: Collection[str]
) -> dict:
    """The files over the size limit that were not read whole, with their size and what was read
    of each, as lines and as byte offsets: install scripts first, then what else the component
    runs (``running``), then those read in part. And how many there are."""
    whole = {f.relpath for f in large.files} - large.partial.keys()
    paths = sorted({*large.partial, *large.unread, *index.large} - whole, key=lambda p: (
        p not in index.install_scripts, p not in running, p not in large.partial, p))
    if not paths:
        return {}
    listed = []
    for relpath in paths[:MAX_FILES_NOT_FULLY_READ]:
        cut = large.partial.get(relpath)
        if cut is None:
            size = _file_size(index, relpath)
            entry = {"file": relpath, "size": size, "lines_read": [], "bytes_read": []}
            # The walk reads an entry point or install script whatever its shape, up to a higher
            # limit. A bundle that only a hook or an editor task starts is skipped at any limit.
            if relpath not in entry_points and reads_like_bundle(index.root / relpath, size):
                entry["minified"] = True
            listed.append(entry)
            continue
        read = [[1, max(1, cut.separator - 1)]]
        offsets = [[0, cut.head_end]]
        if cut.tail_start < cut.size:
            offsets.append([cut.tail_start, cut.size])
            read.append([cut.tail_line, cut.tail_line + cut.tail_lines - 1])
        listed.append({"file": relpath, "size": cut.size, "lines_read": read,
                       "bytes_read": offsets})
    return {"files_not_fully_read": listed, "files_not_fully_read_count": len(paths)}


def _metadata(
    index: FileIndex, findings: list[Finding], suppressed_count: int,
    baseline_count: int | None = None,
    baseline_malicious: list[str] | None = None,
    limits: ReadLimits = DEFAULT_LIMITS,
    large: LargeFiles = LargeFiles(),  # noqa: B008 - frozen
    running: Collection[str] = (),
    entry_points: Collection[str] = (),
) -> dict:
    by_severity = {s.value: 0 for s in Severity}
    for f in findings:
        by_severity[f.severity.value] += 1
    # Only when a baseline was given: how many of the suppressed occurrences it accounted for,
    # and which malicious-indicator rules it silenced (only when it silenced one).
    baseline = {} if baseline_count is None else {"baseline_suppressed_count": baseline_count}
    if baseline_malicious:
        baseline["baseline_suppressed_malicious"] = list(baseline_malicious)
    return {
        "skilltotal_version": __version__,
        "schema_version": REPORT_SCHEMA_VERSION,
        "ruleset_version": RULESET_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "files_indexed": index.stats.get("indexed", 0) + len(large.files),
        "files_skipped_binary": index.stats.get("skipped_binary", 0),
        "files_skipped_large": index.stats.get("skipped_large", 0) - sum(
            f.relpath in index.large for f in large.files if f.relpath not in large.partial),
        "scanners_run": [s.name for s in SCANNERS],
        "findings_by_severity": by_severity,
        "suppressed_count": suppressed_count,
        **baseline,
        # What was read of a file at most, and the files over it: for each, the lines that were
        # read, none for a file not read at all.
        "file_limits": {
            "code_bytes": limits.code, "data_bytes": limits.data,
            "entry_point_bytes": limits.entry,
            "extension_entry_point_bytes": limits.extension_entry,
        },
        **_files_not_fully_read(index, large, running, entry_points),
        # Per MCP tool, a hash of its description and of its schema: what `skilltotal diff`
        # compares to show a tool definition that changed between two versions.
        "mcp_tools": tool_definitions(index),
    }
