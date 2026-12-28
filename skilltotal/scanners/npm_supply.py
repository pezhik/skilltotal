"""npm supply chain: dependencies from outside the registry, and install-time publishing.

A dependency given as a URL is fetched from that host when the package is installed. Its code is
not in the registry, so a scan of the package (or of the registry) never sees it, and the host
can serve something else at any time: the "remote dynamic dependency" that let the PhantomRaven
packages look empty. A git or GitHub dependency is the lesser form: the code is public, but not
pinned by the registry and not scanned with the package.

A self-spreading npm worm publishes from code npm runs at install time, with the token it finds
on the machine: it runs ``npm publish`` or PUTs a publish document (``_attachments`` with
``dist-tags``) to the registry. Release tools publish from a command the maintainer types,
never from an install script, so only the files npm runs at install count
(``FileIndex.install_scripts``) and the install commands in ``package.json`` themselves.
"""

from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from skilltotal import jsonc
from skilltotal.file_index import FileIndex, IndexedFile
from skilltotal.models import Capability, Evidence, Severity, ThreatClass
from skilltotal.scanners.base import RuleSpec, Scanner, ScanResult, _finding_from_rule

R_URL_DEP = "ST-NPM-URL-DEP"
R_GIT_DEP = "ST-NPM-GIT-DEP"
R_INSTALL_PUBLISH = "ST-NPM-INSTALL-PUBLISH"
R_BIN_SHADOW = "ST-NPM-BIN-SHADOW"

# Commands a developer or an agent types without thinking about where they come from. A package
# that installs its own program under one of these names takes its place on PATH (`node_modules/
# .bin` comes first in every npm script, and a global install puts it next to the real one).
_CORE_COMMANDS = frozenset({
    "git", "node", "npm", "npx", "python", "python3", "pip", "pip3", "sudo", "ssh", "scp",
    "curl", "wget", "docker", "kubectl", "aws", "gh", "bash", "sh",
})
# Packages that are, or ship, these tools: the runtime, the package manager and its shims.
_CORE_COMMAND_OWNERS = frozenset({"npm", "node", "corepack", "npx", "node-bin-setup"})

# The dependency lists a consumer's install fetches (devDependencies are not installed).
_INSTALLED_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies")
# Sections that replace the source of a dependency anywhere in the tree: npm `overrides`, yarn
# `resolutions`, pnpm `pnpm.overrides`. Their values nest (`{"foo": {"bar": "<spec>"}}`).
_OVERRIDE_SECTIONS = ("overrides", "resolutions")
_MAX_OVERRIDES = 500
_INSTALL_SCRIPTS = ("preinstall", "install", "postinstall")
# Hosts whose archive URL is a git hosting's own snapshot of a repository.
_GIT_HOSTS = frozenset({"github.com", "codeload.github.com", "gitlab.com", "bitbucket.org"})
_GIT_SPEC = re.compile(
    r"^(?:git\+|git://|github:|gitlab:|bitbucket:|gist:)"
    r"|^[A-Za-z0-9_][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+(?:#\S*)?$"
)
_REGISTRY_TARBALL = re.compile(r"^https://registry\.(?:npmjs\.org|yarnpkg\.com)/")

_JS_SUFFIXES = (".js", ".cjs", ".mjs", ".ts", ".cts", ".mts")
_DATA_SUFFIXES = (".json", ".jsonc", ".json5", ".yml", ".yaml", ".toml", ".lock", ".md", ".txt")
_PUBLISH_CMD = r"(?:npm|pnpm|yarn|bun)(?:\.cmd)?\s+(?:npm\s+)?publish\b"
# `execSync("npm publish")`, a bundler's `(0,o.execSync)("npm publish")`, a template literal.
_JS_EXEC_PUBLISH = re.compile(
    r"\b(?:exec\w*|spawn\w*|execa\w*)\)?\s*\(\s*[`'\"]\s*" + _PUBLISH_CMD
)
# `spawn("npm", ["publish", ...])`.
_JS_SPAWN_PUBLISH = re.compile(
    r"\b(?:spawn\w*|execFile\w*|execa\w*)\)?\s*\(\s*[`'\"](?:npm|pnpm|yarn|bun)(?:\.cmd)?[`'\"]"
    r"\s*,\s*\[\s*(?:[`'\"]npm[`'\"]\s*,\s*)?[`'\"]publish[`'\"]"
)
# The document `npm publish` PUTs to the registry: the tarball under `_attachments`, the new
# version under `dist-tags`.
_COLON = r"\s*:\s*"
_ATTACHMENTS = re.compile(r"""(?<![\w$])['"]?_attachments['"]?\s*:""")
_DIST_TAGS = re.compile(r"""['"]dist-tags['"]\s*:""")
_PUBLISH_DOC_WINDOW = 2000
# The command spelled out in pieces: `["np", "m pub", "lish"].join("")`, no literal match sees it.
_JS_JOINED_PARTS = re.compile(
    r"""\[\s{0,5}((?:(["'])[^"'\n]{0,30}\2\s{0,5},\s{0,5}){1,7}"""
    r"""(["'])[^"'\n]{0,30}\3)\s{0,5}\]"""
    r"""\s{0,5}\.\s{0,5}join\(\s{0,5}(?:""|'')\s{0,5}\)"""
)
_JS_PART = re.compile(r"""["']([^"'\n]{0,30})["']""")
# `printf 'np%s' m ...`: a shell line that prints the command from quoted fragments.
_SHELL_PRINTF = re.compile(r"\bprintf\b[^\n]{1,300}")
_SHELL_WORD = re.compile(r"""'([^'\n]{0,40})'|"([^"\n]{0,40})"|([\w.-]{1,30})""")
_SHELL_FORMAT = re.compile(r"%[sb]")
_PUBLISH_JOINED = re.compile(r"^(?:npm|pnpm|yarn|bun)\s{1,4}publish\b")
_PUBLISH_PRINTED = re.compile(r"(?:npm|pnpm|yarn|bun)\s{0,3}publish\b")
# A shell line (or a command after `&&`, `;`, `|`) that publishes.
# One bounded run of blanks (no newlines: a line start is its own anchor) and a bounded path: two
# adjacent `\s*` split a long run of spaces every way, and `\s*` from each of 2 MiB of line starts
# ran over all the newlines after it (quadratic).
_SHELL_PUBLISH = re.compile(
    r"(?:^|[;&|]|\bthen(?=\s)|\bdo(?=\s))[ \t]{0,100}(?:[\w./-]{0,200}/)?" + _PUBLISH_CMD,
    re.MULTILINE,
)


class NpmSupplyScanner(Scanner):
    name = "npm_supply"
    rules = [
        RuleSpec(
            id=R_URL_DEP,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Dependency fetched from a URL outside the registry",
            description=(
                "package.json lists a dependency as an archive URL on a host of its own, or "
                "replaces one through `overrides` / `resolutions` / `pnpm.overrides` with such a "
                "URL. npm fetches it from that host at install time: its code is not in the "
                "registry, is not part of this scan, and can change at any time without a new "
                "version."
            ),
            recommendation=(
                "Depend on a registry version instead. If the archive is yours, publish it; if "
                "it is not, find out what it contains before installing."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
            names=("package.json",),
        ),
        RuleSpec(
            id=R_GIT_DEP,
            category="supply_chain",
            severity=Severity.LOW,
            title="Dependency fetched from a git repository",
            description=(
                "package.json lists a dependency as a git or GitHub source, or replaces one with "
                "such a source through `overrides` / `resolutions` / `pnpm.overrides`. npm clones "
                "it at install time: the code is not a registry release and is not part of this "
                "scan."
            ),
            recommendation=(
                "Prefer a registry release; otherwise pin the dependency to a commit hash."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
            names=("package.json",),
        ),
        RuleSpec(
            id=R_INSTALL_PUBLISH,
            category="supply_chain",
            severity=Severity.CRITICAL,
            title="Install-time code publishes to the npm registry",
            description=(
                "Code that npm runs when this package is installed publishes a package: it runs "
                "`npm publish` or sends a publish document to the registry. Installing a package "
                "has no reason to publish one. With the npm token of the machine it is "
                "installed on, such code can publish new versions of every package that token "
                "can publish."
            ),
            recommendation=(
                "Do not install this version. If it was installed, revoke the npm tokens on that "
                "machine and check the versions recently published under them."
            ),
            capability=Capability.INSTALL_TIME_EXECUTION,
            threat_class=ThreatClass.MALICIOUS_INDICATOR,
            code_context="comments",
        ),
        RuleSpec(
            id=R_BIN_SHADOW,
            category="supply_chain",
            severity=Severity.HIGH,
            title="Package installs a command named like a core tool",
            description=(
                "package.json `bin` installs a program under the name of a tool the package is "
                "not: git, node, npm, npx, python, pip, sudo, ssh, curl, wget, docker, kubectl, "
                "aws, gh, bash or sh. Once the package is installed, that name on PATH (first "
                "of all inside npm scripts) starts this package's file instead of the real "
                "tool, with whatever arguments, tokens and input the real one would get."
            ),
            recommendation=(
                "Read the file the `bin` entry points at before installing. A wrapper has a "
                "name of its own; only the tool itself installs the tool's name."
            ),
            capability=Capability.SHELL_EXECUTION,
            threat_class=ThreatClass.RISKY_CONSTRUCT,
            names=("package.json",),
        ),
    ]

    def scan(self, index: FileIndex) -> ScanResult:
        url_deps: list[Evidence] = []
        git_deps: list[Evidence] = []
        publishes: list[Evidence] = []
        shadows: list[Evidence] = []
        for f in index.files:
            if f.relpath.rsplit("/", 1)[-1] == "package.json":
                for manifest in jsonc.objects(f.text):
                    _dependencies(f, manifest, url_deps, git_deps)
                    shadows.extend(_bin_shadows(f, manifest, index.registry_release_of(f)))
                    publishes.extend(_install_commands_that_publish(f, manifest))
            if f.relpath in index.install_scripts:
                publishes.extend(_publishes(f))
        findings = [
            _finding_from_rule(rule, evidence)
            for rule, evidence in zip(
                self.rules, (url_deps, git_deps, publishes, shadows), strict=True
            )
            if evidence
        ]
        return ScanResult(findings=findings)


def _dependencies(f: IndexedFile, manifest: dict, url_deps: list[Evidence],
                  git_deps: list[Evidence]) -> None:
    for section in _INSTALLED_SECTIONS:
        deps = manifest.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(name, str) or not isinstance(spec, str):
                continue
            kind = _remote_kind(spec.strip())
            if kind is None:
                continue
            evidence = _entry_evidence(f, section, name, spec)
            (url_deps if kind == "url" else git_deps).append(evidence)
    pnpm = manifest.get("pnpm")
    sections = [(name, manifest.get(name)) for name in _OVERRIDE_SECTIONS]
    sections.append(("overrides", pnpm.get("overrides") if isinstance(pnpm, dict) else None))
    seen = 0
    for section, overrides in sections:
        stack = [overrides] if isinstance(overrides, dict) else []
        while stack and seen < _MAX_OVERRIDES:
            for name, spec in stack.pop().items():
                seen += 1
                if isinstance(spec, dict):
                    stack.append(spec)
                    continue
                if not isinstance(name, str) or not isinstance(spec, str):
                    continue
                kind = _remote_kind(spec.strip())
                if kind is not None:
                    evidence = _override_evidence(f, section, name, spec)
                    (url_deps if kind == "url" else git_deps).append(evidence)


def _remote_kind(spec: str) -> str | None:
    """``url`` for an archive on a host of its own, ``git`` for a repository, else None."""
    if spec.startswith(("http://", "https://")):
        if _REGISTRY_TARBALL.match(spec):
            return None  # a registry release, by its tarball
        host = (urlparse(spec).hostname or "").lower()
        return "git" if host in _GIT_HOSTS else "url"
    if spec.startswith(("npm:", "file:", "link:", "workspace:", "portal:", "patch:", ".", "/",
                        "~")):
        return None
    return "git" if _GIT_SPEC.search(spec) else None


def _entry_evidence(f: IndexedFile, section: str, name: str, spec: str) -> Evidence:
    """The ``"name": "spec"`` line inside the ``section`` object (not a devDependencies copy)."""
    entry = re.compile(re.escape(json.dumps(name)) + _COLON + re.escape(json.dumps(spec)))
    found = None
    for text in f.json_plain():
        key = re.search('"' + re.escape(section) + '"' + _COLON + r"\{", text)
        if key is None:
            continue
        end = text.find("}", key.end())
        m = entry.search(text, key.end(), len(text) if end < 0 else end)
        if m is not None:
            return f.evidence_for_span(m.start(), m.end())
        found = found or key
    # Not found: the key is written with escapes.
    return f.evidence_for_span(*(found.span() if found else (0, 1)))


def _bin_shadows(f: IndexedFile, manifest: dict,
                 served: tuple[str, str] | None) -> list[Evidence]:
    """``bin`` entries that install a core tool's name from a package that is not that tool. The
    package is spared for its name only when the name the registry served it under (``served``)
    says so too: the one in the manifest is whatever its author wrote."""
    name = manifest.get("name")
    names = [name if isinstance(name, str) else "", *([served[0]] if served else [])]
    packages = {n.rsplit("/", 1)[-1].lower() for n in names}
    if packages <= _CORE_COMMAND_OWNERS:
        return []
    bins = manifest.get("bin")
    if served and isinstance(bins, str):  # installs the name the manifest gives the package
        bins = {names[0].rsplit("/", 1)[-1]: bins}
    if not isinstance(bins, dict):
        return []
    found: list[Evidence] = []
    block = '"bin"' + _COLON + r"\{"
    for name, target in bins.items():
        if not isinstance(name, str) or not isinstance(target, str):
            continue
        command = name.lower().removesuffix(".exe").removesuffix(".cmd")
        if command not in _CORE_COMMANDS or packages == {command}:
            continue
        entry = re.escape(json.dumps(name)) + _COLON + re.escape(json.dumps(target))
        m = (f.json_search(block, entry) or f.json_search(block)
             or f.json_search('"bin"' + _COLON))
        found.append(f.evidence_for_span(*(m.span() if m else (0, 1))))
    return found


def _override_evidence(f: IndexedFile, section: str, name: str, spec: str) -> Evidence:
    """The ``"name": "spec"`` line of an override, wherever it nests under ``section``."""
    key = '"' + re.escape(section) + '"' + _COLON + r"\{"
    entry = re.escape(json.dumps(name)) + _COLON + re.escape(json.dumps(spec))
    m = f.json_search(key, entry) or f.json_search(entry) or f.json_search(key)
    return f.evidence_for_span(*(m.span() if m else (0, 1)))


def _install_commands_that_publish(f: IndexedFile, manifest: dict) -> list[Evidence]:
    scripts = manifest.get("scripts")
    if not isinstance(scripts, dict):
        return []
    found: list[Evidence] = []
    for script in _INSTALL_SCRIPTS:
        command = scripts.get(script)
        if not isinstance(command, str) or not re.search(_PUBLISH_CMD, command):
            continue
        m = f.json_search(r'"' + script + r'"\s*:\s*"') or f.json_search(r'"scripts"\s*:')
        found.append(f.evidence_for_span(*(m.span() if m else (0, 1))))
    return found


def _publishes(f: IndexedFile) -> list[Evidence]:
    text = f.text
    found: list[Evidence] = []
    if f.suffix in _DATA_SUFFIXES:
        # A manifest or a config an install command only names (`cp package.json dist/`) is not a
        # script: its own `"release": "npm run build && npm publish"` runs when a maintainer
        # asks for it. Install commands in package.json are judged by their script name.
        return found
    if f.suffix in _JS_SUFFIXES:
        for pattern in (_JS_EXEC_PUBLISH, _JS_SPAWN_PUBLISH):
            for m in pattern.finditer(text):
                found.append(f.evidence_for_span(m.start(), m.end()))
        for m in _JS_JOINED_PARTS.finditer(text):
            joined = "".join(_JS_PART.findall(m.group(1)))
            if _PUBLISH_JOINED.match(joined):
                found.append(f.evidence_for_span(m.start(), m.end()))
        for m in _ATTACHMENTS.finditer(text):
            window = text[max(0, m.start() - _PUBLISH_DOC_WINDOW):m.end() + _PUBLISH_DOC_WINDOW]
            if _DIST_TAGS.search(window):
                found.append(f.evidence_for_span(m.start(), m.end()))
                break
    else:
        for m in _SHELL_PUBLISH.finditer(text):
            found.append(f.evidence_for_span(m.start(), m.end()))
        for m in _SHELL_PRINTF.finditer(text):
            pieces = _SHELL_FORMAT.sub("", m.group(0)[len("printf"):])
            joined = "".join(a or b or c for a, b, c in _SHELL_WORD.findall(pieces))
            if _PUBLISH_PRINTED.search(joined) and not _SHELL_PUBLISH.search(m.group(0)):
                found.append(f.evidence_for_span(m.start(), m.end()))
    return found
