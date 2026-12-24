"""The installed-component inventory as one HTML file a person can mail to someone else.

``skilltotal inventory --html FILE`` writes it. The file needs nothing but a browser: no script, no
font, image or style from elsewhere, and a content security policy that allows only its own style
sheet, by hash. It reads on a phone and prints.

Everything about a component is hostile input here. Names, paths, notes and reasons come from
configuration files and packages anyone can write, so each one goes through :class:`_Text`: hidden
and direction-changing characters are written out, long values are cut, and the result is escaped.
The file is meant to leave the machine, so a home folder is shown as ``~``, a login in a URL is
dropped, and evidence is a place (file and line), never the text found there.

Pure library: it takes what the CLI's inventory command collected and returns a string.
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from skilltotal import RULESET_DATE, RULESET_VERSION, __version__, not_analyzed
from skilltotal.owasp import OWASP_TAXONOMY
from skilltotal.report import accepted_text, drift_text, one_line
from skilltotal.sbom import purl_from_source

PROJECT_URL = "https://www.skilltotal.ai"
_RISK_CLASSES = ("malicious_indicator", "risky_construct")
_PLACES_SHOWN = 3
_MAX_TEXT = 400

# Verdict -> (words, style class), worst first; the table and the counts follow this order.
_VERDICTS: dict[str, tuple[str, str]] = {
    "malicious": ("Malicious indicators", "bad"),
    "critical": ("Critical risk", "bad"),
    "high": ("High risk", "bad"),
    "risky": ("Runs a downloaded script", "bad"),
    "medium": ("Medium risk", "warn"),
    "error": ("Scan failed", "warn"),
    "not_scanned": ("Not scanned", "none"),
    "remote": ("Remote, not scanned", "none"),
    "listed": ("Listed, not scanned", "none"),
    "low": ("Low risk", "ok"),
    "this_tool": ("This scanner", "none"),
}
_ORDER = {key: n for n, key in enumerate(_VERDICTS)}
_KINDS = {
    "mcp_server": "MCP server",
    "plugin": "Plugin",
    "skill": "Skill",
    "editor_extension": "Editor extension",
}
_OWASP_TITLES = {c.id: c.title for c in OWASP_TAXONOMY}

_STYLE = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; background: #fff; color: #1b2026; font: 16px/1.5 system-ui, -apple-system,
  "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif; }
main { max-width: 1040px; margin: 0 auto; padding: 40px 24px 32px; }
h1 { font-size: 28px; line-height: 1.2; margin: 0 0 8px; }
h2 { font-size: 20px; line-height: 1.3; margin: 40px 0 12px; }
h3 { font-size: 17px; line-height: 1.35; margin: 0; }
p { margin: 0 0 12px; max-width: 72ch; }
ul { margin: 0 0 12px; padding-left: 20px; max-width: 80ch; }
li { margin: 0 0 6px; }
code { font: 14px/1.5 ui-monospace, SFMono-Regular, Consolas, "Liberation Mono", monospace; }
h1, h2, h3, p, li, td, dd, code { overflow-wrap: anywhere; }
.muted { color: #56606b; }
.small { font-size: 14px; }
.facts { display: grid; grid-template-columns: max-content 1fr; gap: 4px 20px; margin: 20px 0 0; }
.facts dt { color: #56606b; }
.facts dd { margin: 0; }
.counts { list-style: none; display: flex; flex-wrap: wrap; gap: 8px 32px; margin: 0; padding: 0;
  max-width: none; }
.counts li { margin: 0; }
.counts b { font-size: 24px; margin-right: 8px; font-variant-numeric: tabular-nums; }
table { width: 100%; border-collapse: collapse; }
th { text-align: left; font-size: 14px; font-weight: 600; color: #56606b; }
th, td { padding: 10px 16px 10px 0; border-bottom: 1px solid #d8dde3; vertical-align: top; }
.verdict { font-weight: 600; }
.bad { color: #a3161c; }
.warn { color: #7d4b00; }
.ok { color: #1d6638; }
.none { color: #56606b; }
article { border-top: 1px solid #d8dde3; padding: 16px 0 8px; }
article > p { margin: 4px 0 8px; }
footer { margin-top: 48px; border-top: 1px solid #d8dde3; padding-top: 16px; }
a { color: inherit; }
@media screen and (max-width: 700px) {
  main { padding: 24px 16px; }
  h1 { font-size: 24px; }
  .facts { grid-template-columns: 1fr; gap: 0; }
  .facts dd { margin-bottom: 8px; }
  .counts { display: block; }
  .counts li { display: flex; align-items: baseline; }
  .counts b { min-width: 2ch; }
  table, tbody, tr, td { display: block; width: 100%; }
  thead { display: none; }
  tr { border-bottom: 1px solid #d8dde3; padding: 12px 0; }
  td { border: 0; padding: 2px 0; }
  td bdi { font-weight: 600; }
  td[data-label]::before { content: attr(data-label) ": "; color: #56606b; font-weight: 400; }
}
@media print {
  body { font-size: 11pt; }
  main { max-width: none; padding: 0; }
  tr, article { break-inside: avoid; }
  h2, h3 { break-after: avoid; }
  thead { display: table-header-group; }
}
"""

_SURROGATE = re.compile("[\ud800-\udfff]")
_URL_LOGIN = re.compile(r"(?<=://)[^/\s@]{1,300}@")
# A home folder other than this one's: another account's, or this one's as WSL or Git Bash
# writes it. `src/home/x` inside a component is none.
_ANY_HOME = re.compile(
    r"(?<![\w.~-])(?:[A-Za-z]:|/mnt/[a-z]|/[a-z])?[\\/]+(?:Users|home)[\\/]+"
    r"(?:[^\\/\r\n\"'<>|:*?]{1,64}(?=[\\/])|[^\\/\s\"'<>|:*?]{1,64})",
    re.IGNORECASE,
)


class _Text:
    """Turns a value from outside into text that is safe to put in the page."""

    def __init__(self, home: Path | None):
        self._home: re.Pattern[str] | None = None
        parts = [p for p in re.split(r"[\\/]+", str(home)) if p] if home is not None else []
        if parts:
            # The separators as written, doubled (JSON) or turned round, a blank also as in a URL;
            # and the folder name Claude Code makes of a path (`C--Users-ann-project`).
            path = (r"[\\/]?" if ":" in parts[0] else r"[\\/]") + r"[\\/]{1,2}".join(
                re.escape(p).replace("\\ ", "(?: |%20)") for p in parts)
            flat = "-".join(re.sub(r"[^A-Za-z0-9]", "-", p) for p in parts)
            flat = flat if ":" in parts[0] else f"-{flat}"
            self._home = re.compile(rf"(?<!\w)(?:{path}|{re.escape(flat)})(?![\w.])",
                                    re.IGNORECASE)

    def __call__(self, value: object, limit: int = _MAX_TEXT) -> str:
        text = _SURROGATE.sub("\ufffd", str(value if value is not None else ""))
        if self._home is not None:
            text = self._home.sub("~", text)
        text = _URL_LOGIN.sub("", _ANY_HOME.sub("~", text))
        if len(text) > limit:
            text = text[:limit] + "\u2026"
        return html.escape(one_line(text), quote=True)


def component_details(report: dict[str, Any]) -> dict[str, Any]:
    """What the page shows of one component's scan: its risk findings, with places and no text
    from the files, and what was not read."""
    findings = []
    for f in report.get("findings") or []:
        if not isinstance(f, dict) or f.get("threat_class") not in _RISK_CLASSES:
            continue
        places = [(e.get("file"), e.get("line_start")) for e in f.get("evidence") or []
                  if isinstance(e, dict)]
        findings.append({
            "title": f.get("title") or f.get("id"),
            "id": f.get("id"),
            "severity": f.get("severity"),
            "owasp": [c for c in f.get("owasp") or [] if c in _OWASP_TITLES],
            "places": list(dict.fromkeys(places)),
        })
    return {"findings": findings, "unread": not_analyzed.lines(report.get("verdict"))}


def _verdict_key(item: dict[str, Any], scanned: bool) -> str:
    verdict = item.get("verdict")
    if verdict in _VERDICTS:
        return str(verdict)
    for key in ("this_tool", "risky", "remote", "error"):
        if item.get(key):
            return key
    return "listed" if item.get("scannable") and not scanned else "not_scanned"


def _version(item: dict[str, Any]) -> str:
    if item.get("version"):
        return str(item["version"])
    purl = purl_from_source(item.get("source"))
    tail = purl.split("/", 1)[1] if purl else ""
    return tail.rsplit("@", 1)[1] if "@" in tail else ""


def _needs_attention(item: dict[str, Any]) -> bool:
    """The components the text output counts as needing attention."""
    return bool(item.get("verdict") in ("malicious", "critical", "high") or item.get("risky")
                or item.get("guard") == "block" or item.get("drift"))


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}{'' if n == 1 else 's'}"


def _items(lines: Iterable[str]) -> str:
    """A list; the lines are safe already."""
    return "<ul>" + "".join(f"<li>{line}</li>" for line in lines) + "</ul>"


def _rows(rows: list[tuple[str, dict[str, Any]]], details: dict[int, dict[str, Any]],
          text: _Text) -> str:
    out = []
    for key, item in rows:
        words, style = _VERDICTS[key]
        name = text(item.get("name"), 160)
        version = text(_version(item), 60)
        source = text(item.get("source") or "", 200)
        shown = f"<br><span class=\"muted small\">{source}</span>" if source else ""
        blocked = ("<br><span class=\"small bad\">Blocked by guard</span>"
                   if item.get("guard") == "block" else "")
        partly = ("<br><span class=\"small muted\">Read in part</span>"
                  if details.get(id(item), {}).get("unread") else "")
        out.append(
            "<tr>"
            f"<td><bdi>{name}</bdi>{shown}</td>"
            f"<td data-label=\"Kind\">{text(_KINDS.get(str(item.get('kind')), item.get('kind')))}"
            "</td>"
            f"<td data-label=\"Version\">{version or 'not known'}</td>"
            f"<td data-label=\"Used by\">{text(item.get('host'), 120)}</td>"
            f"<td data-label=\"Verdict\"><span class=\"verdict {style}\">{words}</span>{blocked}"
            f"{partly}</td></tr>")
    return ("<table><thead><tr><th>Name</th><th>Kind</th><th>Version</th><th>Used by</th>"
            "<th>Verdict</th></tr></thead><tbody>" + "".join(out) + "</tbody></table>")


def _finding(finding: dict[str, Any], text: _Text) -> str:
    places = [f"<code>{text(file, 200)}:{text(line, 12)}</code>"
              for file, line in finding["places"][:_PLACES_SHOWN]]
    more = len(finding["places"]) - len(places)
    where = ", ".join(places) + (f" and {more} more" if more > 0 else "")
    owasp = "; ".join(f"OWASP {c} {_OWASP_TITLES[c]}" for c in finding["owasp"])
    return (f"<strong>{text(finding['title'])}</strong><br>"
            f"<span class=\"small\">Severity: {text(finding['severity'], 20)}. "
            f"{owasp or 'No OWASP Agentic Skills category'}.<br>{where}</span>")


def _detail(key: str, item: dict[str, Any], details: dict[str, Any], text: _Text) -> str:
    """The section of one component with something to say, or ""."""
    lines = [f"Blocked by <code>skilltotal guard</code>: {text(str(reason).replace('`', ''))}"
             for reason in item.get("guard_reasons") or []]
    if item.get("risky") and item.get("note"):
        lines.append(text(item["note"]))
    if item.get("drift") and not item["drift"].get("blocks"):
        lines.append(text(drift_text(item["drift"])))
    lines += [_finding(f, text) for f in details.get("findings") or []]
    if item.get("accepted"):
        lines.append(text(accepted_text(item["accepted"])))
    if item.get("secrets"):
        lines.append(f"{_count(len(item['secrets']), 'secret')} written into its configuration "
                     "entry. The value is not in this file.")
    if not lines:
        return ""
    words, style = _VERDICTS[key]
    return (f"<article><h3><bdi>{text(item.get('name'), 160)}</bdi></h3>"
            f"<p class=\"small\"><span class=\"verdict {style}\">{words}</span> "
            f"<span class=\"muted\">in {text(item.get('host'), 120)}</span></p>"
            f"{_items(lines)}</article>")


def _unchecked(rows: list[tuple[str, dict[str, Any]]], details: dict[int, dict[str, Any]],
               text: _Text) -> list[str]:
    """One line per component that was not scanned, or not in full, and why."""
    lines = []
    for key, item in rows:
        why: list[str] = []
        if item.get("error"):
            why.append(f"the scan failed: {text(item['error'])}")
        elif key not in ("this_tool", "listed") and item.get("note"):
            why.append(text(item["note"]))
        elif key == "not_scanned":
            why.append("no source to scan could be derived")
        why += [text(line) for line in details.get(id(item), {}).get("unread") or []]
        if why:
            lines.append(f"<strong><bdi>{text(item.get('name'), 160)}</bdi></strong> "
                         f"<span class=\"muted\">({text(item.get('host'), 120)})</span>: "
                         + " ".join(w if w.endswith((".", "\u2026")) else w + "." for w in why))
    return lines


_LIMITS = (
    "It reads files and runs nothing. What a component downloads or decides while it runs is not "
    "in the result.",
    "It matches written rules. A technique that no rule describes is not reported, so a low "
    "result does not mean that a component is safe.",
    "A finding shows what the files contain. It does not prove what the author meant, and some "
    "findings are harmless in context.",
    "It covers a component's own files. The packages a component depends on and the web services "
    "it calls are not scanned.",
    "It covers the places where the supported agents and editors keep their settings. A component "
    "started in another way is not in the list.",
)


def render_inventory_html(
    items: list[dict[str, Any]],
    details: list[dict[str, Any] | None],
    *,
    command: str,
    made: datetime | None = None,
    home: Path | None = None,
    scanned: bool = True,
    notes: Iterable[str] = (),
) -> str:
    """The page. ``details[n]`` is :func:`component_details` of ``items[n]``'s scan, None when it
    was not scanned. ``command`` is the command line to name, ``notes`` what this run left out or
    looked up, ``home`` the folder to show as ``~``."""
    text = _Text(home)
    made = (made or datetime.now(timezone.utc)).astimezone(timezone.utc)
    by_item = {id(item): detail for item, detail in zip(items, details, strict=True) if detail}
    rows = sorted(((_verdict_key(item, scanned), item) for item in items),
                  key=lambda row: (_ORDER[row[0]], str(row[1].get("name", "")).lower()))
    counts = Counter(key for key, _ in rows)
    attention = sum(_needs_attention(item) for item in items)
    digest = base64.b64encode(hashlib.sha256(_STYLE.encode("utf-8")).digest()).decode("ascii")

    facts = [
        ("Made", f"{made.day} {made:%B %Y, %H:%M} UTC"),
        ("Scanner", f"SkillTotal {__version__}, ruleset {RULESET_VERSION} of {RULESET_DATE}"),
        ("Not in this file", "The names of the computer and the user, and text from the scanned "
                             "files. Home folders are shown as ~."),
        *(("Note", text(note)) for note in notes),
    ]
    body = [
        "<h1>AI components installed on one computer</h1>",
        "<p>MCP servers, plugins, skills and editor extensions that AI agents and editors load on "
        "this computer" + (", with the result of a static security scan of each.</p>" if scanned
                           else ". They were listed and not scanned.</p>"),
        "<dl class=\"facts\">"
        + "".join(f"<dt>{name}</dt><dd>{value}</dd>" for name, value in facts) + "</dl>",
        "<h2>Summary</h2>",
    ]
    unchecked = _unchecked(rows, by_item, text)
    if items:
        body.append(f"<p>{_count(len(items), 'component')} found."
                    + (f" {attention} need{'s' if attention == 1 else ''} attention."
                       if attention else "")
                    + (f" {len(unchecked)} could not be checked in full." if unchecked else "")
                    + "</p>")
        body.append("<ul class=\"counts\">" + "".join(
            f"<li><b>{counts[key]}</b><span class=\"{style}\">{words}</span></li>"
            for key, (words, style) in _VERDICTS.items() if counts[key]) + "</ul>")
        body.append("<h2>Components</h2>" + _rows(rows, by_item, text))
    else:
        body.append("<p>No installed AI components (MCP servers, plugins, skills or editor "
                    "extensions) were found.</p>")
    sections = [s for key, item in rows if (s := _detail(key, item, by_item.get(id(item), {}),
                                                         text))]
    if sections:
        body.append("<h2>What was found</h2>" + "".join(sections))
    if unchecked:
        body.append("<h2>What could not be checked, or only in part</h2>" + _items(unchecked))
    body.append("<h2>What a static scan cannot tell</h2>" + _items(_LIMITS))
    body.append(f"<footer class=\"muted small\">Made with <code>{text(command)}</code>, "
                f"<a href=\"{PROJECT_URL}\" rel=\"noreferrer\">{PROJECT_URL[8:]}</a></footer>")
    return (
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; "
        f"style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        "<meta name=\"referrer\" content=\"no-referrer\">\n"
        f"<title>AI components, {made:%Y-%m-%d}</title>\n<style>{_STYLE}</style>\n</head>\n"
        "<body>\n<main>\n" + "\n".join(body) + "\n</main>\n</body>\n</html>\n"
    )
