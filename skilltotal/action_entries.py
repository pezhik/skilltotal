"""The files a JavaScript GitHub Action runs: ``runs.main``, ``runs.pre`` and ``runs.post``.

A runner starts them for every workflow that uses the action, and they usually sit in ``dist/``,
which the walk passes over in a repository as a copy of the sources. Nothing makes them that copy:
the sources can be clean and the committed bundle not.
"""

from __future__ import annotations

import re

from skilltotal.file_index import FileIndex, is_ci_path, is_example_path, is_test_path
from skilltotal.loaded_code import module_file
from skilltotal.scanners.shell_script import _ACTION_NAMES, _yaml_value

# How many entry files of one repository's actions are read (some hold a dozen actions, each with
# a bundle of a megabyte or more).
MAX_ACTION_ENTRIES = 12

_RUNS = re.compile(r"""(?:^|[{,][ \t\r\n]*)(["']?)runs\1[ \t]*:(?=[ \t\r\n{])""", re.MULTILINE)
_NEXT_KEY = re.compile(r"^[^\s#{},]", re.MULTILINE)
_ENTRY_KEY = re.compile(
    r"""(?:^([ \t]+)|[{,][ \t\r\n]*)(["']?)(?:main|pre|post)\2[ \t]*:(?=[ \t\r\n])""", re.MULTILINE)
_FLOW_KEY = re.compile(
    r"""[{,][ \t\r\n]*(["']?)(?:main|pre|post)\1[ \t]*:[ \t\r\n]*(["']?)([^"',}\n]{1,300})""")


def _declared(text: str) -> list[str]:
    """The values of ``runs.main`` / ``runs.pre`` / ``runs.post`` in an action's manifest."""
    runs = _RUNS.search(text)
    if runs is None:
        return []
    if text[runs.end():].lstrip()[:1] == "{":
        return [m.group(3).strip() for m in _FLOW_KEY.finditer(text, runs.end())]
    end = _NEXT_KEY.search(text, runs.end())
    stop = end.start() if end else len(text)
    found = []
    for m in _ENTRY_KEY.finditer(text, runs.end(), stop):
        value = "".join(_yaml_value(text, m.end(), len(m.group(1) or ""))[0]).strip()
        if value:
            found.append(value)
    return found


def action_entry_files(index: FileIndex) -> list[str]:
    """The entry files of the actions in the component, the root action's first, relative to its
    root. An action used only by the repository's own workflows (``.github/``) or kept as a test
    or an example is left out."""
    base = index.root.resolve()
    manifests = sorted(
        (f for f in index.files if f.relpath.rsplit("/", 1)[-1] in _ACTION_NAMES
         and not (is_ci_path(f.relpath) or is_test_path(f.relpath) or is_example_path(f.relpath))),
        key=lambda f: (f.relpath.count("/"), f.relpath),
    )
    found: dict[str, None] = {}
    for manifest in manifests:
        folder = (base / manifest.relpath).parent
        for spec in _declared(manifest.text):
            target = module_file(base, folder, spec)
            if target is not None:
                found[target.relative_to(base).as_posix()] = None
            if len(found) >= MAX_ACTION_ENTRIES:
                return list(found)
    return list(found)
