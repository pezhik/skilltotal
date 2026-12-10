"""SkillTotal — AI Component Security Platform (core engine).

This package is the reusable core engine. Everything here is import-safe and free of
process-level side effects (no printing, no ``sys.exit``) *except* :mod:`skilltotal.cli`,
which is the thin I/O shell. Other products, such as the website's scanner, import
:mod:`skilltotal.engine` directly.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from skilltotal.models import (
        Capability,
        Component,
        Evidence,
        Finding,
        NeedsReview,
        Report,
        RiskLevel,
        Severity,
    )

# Loaded on first use: an agent's hook runs before every shell command (see hook_fast).
_MODELS = ("Capability", "Component", "Evidence", "Finding", "NeedsReview", "Report", "RiskLevel",
           "Severity")


def __getattr__(name: str) -> object:
    if name in _MODELS:
        from skilltotal import models

        return getattr(models, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# --- Versioned contract (consumed by downstream products such as the web app) -----------
# ENGINE_VERSION: semver of the code / public API; pin this from a consumer.
# REPORT_SCHEMA_VERSION: shape of Report.to_dict(); bumps only on schema changes.
# RULESET_VERSION: integer counter of the detection ruleset; bumps when rules change, so a
#   consumer knows when re-scanning old reports may surface new findings.
__version__ = "1.33.0"
ENGINE_VERSION = __version__
REPORT_SCHEMA_VERSION = "1.12"
RULESET_VERSION = 130
# RULESET_DATE: the day ruleset RULESET_VERSION was first released (ISO, UTC). Change it with
#   every RULESET_VERSION bump, together with the "Released" line of the RULES_CHANGELOG.md
#   entry (a release-hygiene test keeps the two equal). The CLI reads it, with no network call,
#   to say when the installed rules are old.
RULESET_DATE = "2026-12-10"

__all__ = [
    "__version__",
    "ENGINE_VERSION",
    "REPORT_SCHEMA_VERSION",
    "RULESET_VERSION",
    "RULESET_DATE",
    "Capability",
    "Component",
    "Evidence",
    "Finding",
    "NeedsReview",
    "Report",
    "RiskLevel",
    "Severity",
]
