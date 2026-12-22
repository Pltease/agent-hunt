#!/usr/bin/env python3
"""Render agent-hunt findings as a self-contained HTML report.

The report is one file: inline CSS, no JavaScript, no CDN and no external
fonts or images, so it opens offline and can be emailed or committed as a
build artifact.  Every dynamic value is escaped with ``html.escape``.

Usage
-----
    python -m src.scanner --log examples/nginx-attack.log --format nginx --html report.html
"""

from __future__ import annotations

import html
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Order in which severity levels are shown; anything unknown sorts last.
LEVEL_ORDER = ("critical", "high", "medium", "low", "informational")

# Fields worth showing in the compact summary row, in preference order.
SUMMARY_FIELDS = (
    "cs-uri-stem",
    "cs-user-agent",
    "Image",
    "ParentImage",
    "CommandLine",
    "errorCode",
    "eventName",
    "operationName",
    "userIdentity.arn",
    "caller",
)

# Maximum characters per field value in the summary row.
FIELD_LIMIT = 200


@dataclass
class ReportMeta:
    log_path: str = ""
    log_format: str = ""
    events_scanned: int = 0
    window: str | None = None
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )


def _escape(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _level_rank(level: str) -> tuple[int, str]:
    lowered = (level or "").lower()
    if lowered in LEVEL_ORDER:
        return LEVEL_ORDER.index(lowered), lowered
    return len(LEVEL_ORDER), lowered


def sort_findings(findings: list[Any]) -> list[Any]:
    """Highest severity first, then by line number, then rule id."""
    return sorted(findings, key=lambda f: (_level_rank(f.level), f.line_no, f.rule_id))


def _summary_fields(fields: dict[str, Any]) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name in SUMMARY_FIELDS:
        value = fields.get(name.lower())
        if value is not None:
            rows.append((name, str(value)[:FIELD_LIMIT]))
            seen.add(name.lower())
    # Include any remaining fields so nothing the rule matched is hidden.
    for key, value in sorted(fields.items()):
        if key.lower() in seen:
            continue
        rows.append((key, str(value)[:FIELD_LIMIT]))
    return rows


def _render_finding(finding: Any) -> str:
    parts: list[str] = []
    level = (finding.level or "unknown").lower()
    parts.append(f'<article class="finding level-{_escape(level)}">')
    parts.append('<div class="finding-head">')
    parts.append(f'<span class="badge badge-{_escape(level)}">{_escape(level.upper())}</span>')
    parts.append(f'<h2>{_escape(finding.title)}</h2>')
    parts.append(f'<span class="kind kind-{_escape(finding.kind)}">{_escape(finding.kind)}</span>')
    parts.append("</div>")

    parts.append('<dl class="meta">')
    parts.append(f"<div><dt>Rule</dt><dd><code>{_escape(finding.rule_id)}</code></dd></div>")
    parts.append(f"<div><dt>Line</dt><dd>{_escape(finding.line_no)}</dd></div>")
    if getattr(finding, "kind", "base") == "correlation" and getattr(finding, "window", None):
        window = finding.window
        parts.append('<div><dt>Window</dt><dd>')
        parts.append(
            f"{_escape(window.get('count', 0))} "
            f"{'distinct value(s)' if 'distinct' in window else 'event(s)'} "
            f"in {_escape(_format_seconds(window.get('window_seconds', 0)))}"
        )
        lines = getattr(finding, "event_lines", []) or []
        if lines:
            parts.append(f", lines {_escape(_line_span(lines))}")
        parts.append("</dd></div>")
        if window.get("start") or window.get("end"):
            parts.append(
                f"<div><dt>Span</dt><dd>{_escape(window.get('start', ''))} "
                f"&rarr; {_escape(window.get('end', ''))}</dd></div>"
            )
        if "distinct" in window:
            parts.append(
                f"<div><dt>Field</dt><dd><code>{_escape(window.get('field', ''))}</code></dd></div>"
            )
    parts.append("</dl>")

    if getattr(finding, "description", ""):
        parts.append(f'<p class="description">{_escape(finding.description)}</p>')

    rows = _summary_fields(finding.fields or {})
    if rows:
        parts.append('<table class="fields"><tbody>')
        for name, value in rows:
            parts.append(
                f"<tr><th>{_escape(name)}</th><td>{_escape(value)}</td></tr>"
            )
        parts.append("</tbody></table>")

    tags = getattr(finding, "tags", []) or []
    if tags:
        parts.append('<div class="tags">')
        for tag in tags:
            parts.append(f'<span class="tag">{_escape(tag)}</span>')
        parts.append("</div>")

    if getattr(finding, "source", ""):
        parts.append(f'<p class="source">source: {_escape(finding.source)}</p>')
    parts.append("</article>")
    return "\n".join(parts)


def _format_seconds(seconds: Any) -> str:
    try:
        value = int(float(seconds))
    except (TypeError, ValueError):
        return str(seconds)
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60)):
        if value >= size and value % size == 0:
            return f"{value // size}{unit}"
    return f"{value}s"


def _line_span(lines: list[int]) -> str:
    if not lines:
        return "-"
    if len(lines) == 1 or lines[0] == lines[-1]:
        return str(lines[0])
    return f"{lines[0]}-{lines[-1]} ({len(lines)} events)"


CSS = """
:root { color-scheme: light dark; --bg: #f6f7f9; --card: #ffffff; --text: #1d232b; --muted: #5b6672; --border: #d9dee5; }
@media (prefers-color-scheme: dark) {
  :root { --bg: #11151b; --card: #1a2029; --text: #e6eaf0; --muted: #9aa6b2; --border: #2c3541; }
}
* { box-sizing: border-box; }
body { margin: 0; padding: 2rem 1rem 4rem; background: var(--bg); color: var(--text); font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 980px; margin: 0 auto; }
h1 { margin: 0 0 .25rem; font-size: 1.6rem; }
.summary { color: var(--muted); margin: 0 0 1.5rem; }
.counts { display: flex; flex-wrap: wrap; gap: .5rem; margin: 0 0 1.5rem; padding: 0; list-style: none; }
.counts li { background: var(--card); border: 1px solid var(--border); border-radius: 999px; padding: .2rem .7rem; font-size: .85rem; }
.finding { background: var(--card); border: 1px solid var(--border); border-left: 5px solid var(--muted); border-radius: 8px; padding: 1rem 1.1rem; margin: 0 0 1rem; }
.level-critical { border-left-color: #8e1b1b; }
.level-high { border-left-color: #c0392b; }
.level-medium { border-left-color: #d68b00; }
.level-low { border-left-color: #3a7ca5; }
.level-informational { border-left-color: #7a8591; }
.finding-head { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem .75rem; }
.finding h2 { font-size: 1.05rem; margin: 0; flex: 1 1 320px; }
.badge { border-radius: 4px; padding: .1rem .5rem; font-size: .72rem; font-weight: 700; letter-spacing: .04em; color: #fff; background: #7a8591; }
.badge-critical { background: #8e1b1b; }
.badge-high { background: #c0392b; }
.badge-medium { background: #b47400; }
.badge-low { background: #3a7ca5; }
.badge-informational { background: #7a8591; }
.kind { font-size: .72rem; color: var(--muted); border: 1px solid var(--border); border-radius: 4px; padding: .05rem .4rem; }
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: .25rem 1rem; margin: .75rem 0 .5rem; }
.meta div { display: flex; gap: .4rem; font-size: .87rem; }
.meta dt { color: var(--muted); }
.meta dd { margin: 0; overflow-wrap: anywhere; }
.description { margin: .5rem 0; color: var(--muted); }
.fields { width: 100%; border-collapse: collapse; margin: .5rem 0; font-size: .87rem; }
.fields th, .fields td { text-align: left; vertical-align: top; padding: .25rem .5rem; border-top: 1px solid var(--border); overflow-wrap: anywhere; }
.fields th { width: 34%; color: var(--muted); font-weight: 500; }
.tags { display: flex; flex-wrap: wrap; gap: .35rem; margin: .5rem 0; }
.tag { font-size: .74rem; background: rgba(127,127,127,.12); border-radius: 4px; padding: .1rem .45rem; }
.source { color: var(--muted); font-size: .8rem; margin: .4rem 0 0; }
.empty { background: var(--card); border: 1px dashed var(--border); border-radius: 8px; padding: 1.25rem; color: var(--muted); }
footer { color: var(--muted); font-size: .8rem; margin-top: 2rem; }
code { font-family: ui-monospace, "SFMono-Regular", Consolas, monospace; font-size: .85em; }
a { color: inherit; }
"""


def render_html(findings: list[Any], meta: ReportMeta | None = None) -> str:
    """Return a complete self-contained HTML document."""
    meta = meta or ReportMeta()
    ordered = sort_findings(findings)

    count_by_level: dict[str, int] = {}
    for finding in ordered:
        level = (finding.level or "unknown").lower()
        count_by_level[level] = count_by_level.get(level, 0) + 1

    count_items = []
    for level in LEVEL_ORDER + tuple(sorted(set(count_by_level) - set(LEVEL_ORDER))):
        if level in count_by_level:
            count_items.append(f"<li>{_escape(level)}: {count_by_level[level]}</li>")

    pieces: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>agent-hunt report</title>",
        f"<style>{CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        "<h1>agent-hunt report</h1>",
    ]

    summary_bits = [f"{meta.events_scanned} events scanned", f"{len(ordered)} finding(s)"]
    if meta.log_path:
        summary_bits.insert(0, f"log: {meta.log_path}")
    if meta.log_format:
        summary_bits.append(f"format: {meta.log_format}")
    if meta.window:
        summary_bits.append(f"window override: {meta.window}")
    pieces.append(f'<p class="summary">{" &middot; ".join(_escape(bit) for bit in summary_bits)}</p>')
    if count_items:
        pieces.append(f'<ul class="counts">{"".join(count_items)}</ul>')

    if ordered:
        pieces.extend(_render_finding(finding) for finding in ordered)
    else:
        pieces.append('<p class="empty">No findings.</p>')

    pieces.append(f"<footer>generated {_escape(meta.generated_at)} &middot; agent-hunt</footer>")
    pieces.append("</main>")
    pieces.append("</body>")
    pieces.append("</html>")
    return "\n".join(pieces)


def write_report(path: Path, findings: list[Any], meta: ReportMeta | None = None) -> None:
    """Write the HTML report to ``path`` as UTF-8."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(findings, meta), encoding="utf-8")
