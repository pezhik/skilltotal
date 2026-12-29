"""How much of a component is read: the size limits by kind of file, and what the rest gets.

A file over 2 MiB (``DEFAULT_LIMITS.code``; an entry point over 3 or 8) is never read with the rest
of a component. It is checked apart (``skilltotal.large_files``), whole up to the limits here. Code
and instructions over them are read at their start and at their end (``skilltotal.file_parts``);
anything else is named as not read.
The limits exist because scan time grows with the text: 6.5 to 25 s of CPU per MiB of code.
"""

from __future__ import annotations

from dataclasses import dataclass

MIB = 1024 * 1024

# Source code by suffix: the languages the scanners read for behavior, and those they do not yet.
CODE_SUFFIXES = frozenset({
    ".py", ".pyw", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts",
    ".sh", ".bash", ".zsh", ".ps1", ".psm1", ".bat", ".cmd",
    ".go", ".rs", ".java", ".rb", ".php", ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh",
    ".hxx", ".cs", ".swift", ".kt", ".kts", ".scala", ".dart", ".lua", ".pl", ".pm", ".ex",
    ".exs", ".erl", ".hrl", ".groovy", ".hs", ".clj", ".cljs", ".cljc", ".r", ".zig",
})
# Other files an interpreter runs. Over the limit they are read at both ends like code.
_RUN_SUFFIXES = frozenset({
    ".pyi", ".pth", ".psd1", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta", ".ksh", ".fish",
    ".command", ".applescript", ".vue", ".svelte",
})
PARTS_SUFFIXES = CODE_SUFFIXES | _RUN_SUFFIXES

# Data and prose: 5 MiB of these cost no more than 2 MiB of code (4 to 9 s against 13 s).
DATA_SUFFIXES = frozenset({
    ".json", ".jsonl", ".ndjson", ".jsonc", ".json5", ".yaml", ".yml", ".toml", ".lock",
    ".csv", ".tsv", ".xml", ".ini", ".cfg", ".conf", ".properties",
    ".md", ".mdx", ".markdown", ".txt", ".rst", ".adoc", ".log",
})


@dataclass(frozen=True)
class ReadLimits:
    """Bytes read of one file, by its kind, and of all the large files of a component together."""

    code: int = 2 * MIB  # code, instruction files and every kind not named below
    data: int = 5 * MIB  # DATA_SUFFIXES
    entry: int = 3 * MIB  # a declared entry point: padding one just past ``code`` hid it
    extension_entry: int = 8 * MIB  # the bundle a VS Code extension runs, routinely 3-4 MB
    large_total: int = 16 * MIB  # all files over 2 MiB of a component (declared entries apart)

    @classmethod
    def of_mib(cls, mib: int) -> ReadLimits:
        """The limits for a user's ``--max-file-size``: every lower limit is raised to ``mib``, and
        at the default for code nothing changes. There is no way below it."""
        if not MIN_FILE_MIB <= mib <= MAX_FILE_MIB:
            raise ValueError(f"expected {MIN_FILE_MIB} to {MAX_FILE_MIB} MiB, got {mib}")
        size, base = mib * MIB, cls()
        return cls(
            code=size, data=max(size, base.data), entry=max(size, base.entry),
            extension_entry=max(size, base.extension_entry),
            large_total=max(base.large_total, 2 * size),
        )


# What a user may set. Files up to 2 MiB are read with the rest of the component, so no limit is
# lower. Past 16 MiB one crafted file would hold a scan for minutes.
MIN_FILE_MIB = 2
MAX_FILE_MIB = 16

DEFAULT_LIMITS = ReadLimits()


def mib_text(size: int) -> str:
    """``size`` bytes for a sentence: ``2 MiB``, ``2.4 MiB``."""
    value = f"{size / MIB:.1f}"
    return f"{value.removesuffix('.0')} MiB"
