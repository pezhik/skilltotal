"""How long ago a release was published, against the shortest age a person asked for.

A gate of ``guard`` and of the install hook, off unless a limit is set. It says nothing about what
the component does: it is never a finding and never part of the score or the verdict, which come
from the component's files alone.

The date is the registry's own, of the exact release. A date anyone else can choose (a git commit's,
a field of the package) proves nothing, so a source without a registry has no known age, and an age
that is not known does not pass as old.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

_AGE_RE = re.compile(r"([0-9]{1,4})([hdw])")
_UNIT = {"h": timedelta(hours=1), "d": timedelta(days=1), "w": timedelta(weeks=1)}
# Read by hand: Python 3.10's fromisoformat takes a fraction of three or six digits only, and the
# Visual Studio Marketplace writes any number of them.
_TIME_RE = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.[0-9]{1,9})?"
    r"(Z|[+-][0-9]{2}:[0-9]{2})?")

NO_REGISTRY = "only a registry package has a publication date that its author does not choose"
NO_DATE = "the registry gave no usable publication date for this release"
FUTURE = "the registry's publication date is in the future"
NO_ANSWER = "the registry did not answer in time with the publication date"
NOT_READ = "the registry could not be asked for the publication date"
NO_RELEASE = "the exact release could not be looked up on the registry"

OLD_ENOUGH, TOO_NEW, UNKNOWN, ACCEPTED = "old enough", "too new", "unknown", "accepted"


def parse_age(text: str) -> timedelta:
    """``7d``, ``48h`` or ``2w``; ``0d`` is no limit. Raises ValueError for anything else: a limit
    that was misread would look like one that is on."""
    match = _AGE_RE.fullmatch(text)
    if not match:
        raise ValueError(
            "a release age is a whole number and a unit: 7d (days), 48h (hours) or 2w (weeks)")
    return int(match.group(1)) * _UNIT[match.group(2)]


def _parse_time(value: object) -> datetime | None:
    match = _TIME_RE.fullmatch(value) if isinstance(value, str) else None
    if not match:
        return None
    zone = match.group(2) or "Z"
    try:
        return datetime.fromisoformat(
            match.group(1) + ("+00:00" if zone == "Z" else zone)).astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def _in_words(span: timedelta) -> str:
    """A length of time rounded down, in days, or in hours below two days."""
    hours = int(span.total_seconds() // 3600)
    number, unit = (hours // 24, "day") if hours >= 48 or hours == 24 else (hours, "hour")
    return "less than an hour" if not hours else f"{number} {unit}{'' if number == 1 else 's'}"


@dataclass(frozen=True)
class ReleaseAge:
    """One release judged against ``limit``. ``why`` says why ``published`` is None."""

    limit: timedelta
    version: str = ""
    published: datetime | None = None
    age: timedelta | None = None
    why: str = ""
    # Why the person let this exact version through before it is old enough (an accept file).
    accepted: str | None = None

    @property
    def status(self) -> str:
        if self.age is not None and self.age >= self.limit:
            return OLD_ENOUGH
        if self.accepted is not None:
            return ACCEPTED
        return UNKNOWN if self.age is None else TOO_NEW

    @property
    def allow(self) -> bool:
        return self.status in (OLD_ENOUGH, ACCEPTED)

    def describe(self) -> str:
        """The facts in one line. Holds dates and numbers only, no text of the component."""
        needed = f"at least {_in_words(self.limit)} required"
        if self.age is None or self.published is None:
            return f"release age not known: {self.why} ({needed})"
        return (f"published {_in_words(self.age)} ago, on {self.published.date().isoformat()} "
                f"({needed})")

    def to_dict(self) -> dict[str, object]:
        out: dict[str, object] = {
            "status": self.status,
            "version": self.version or None,
            "published": self.published.isoformat() if self.published else None,
            "age_days": self.age.days if self.age is not None else None,
            "min_age_days": round(self.limit / timedelta(days=1), 2),
        }
        if self.age is None:
            out["why"] = self.why
        if self.status == ACCEPTED:
            out["accepted_reason"] = self.accepted
        return out


def judge(limit: timedelta, version: str, dates: Iterable[str] | None, *,
          why: str = NO_DATE, now: datetime | None = None) -> ReleaseAge:
    """The age of a release from the dates its files were uploaded, the newest one deciding: a file
    can be added to a release long after the first. One file without a usable date makes the age
    unknown, since that file may be the new one."""
    times = [_parse_time(d) for d in dates or ()]
    known = [t for t in times if t is not None]
    if not known or len(known) != len(times):
        return ReleaseAge(limit, version, why=why)
    published = max(known)
    age = (now or datetime.now(timezone.utc)) - published
    if age < timedelta(0):
        return ReleaseAge(limit, version, why=FUTURE)
    return ReleaseAge(limit, version, published, age)
