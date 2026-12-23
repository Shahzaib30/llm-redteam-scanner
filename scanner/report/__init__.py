"""HTML and JSON reports."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, PackageLoader, StrictUndefined

from .. import __version__
from ..models import ScanReport, Severity, Verdict

DISPLAY_CHARS = 3_000

# Responses in a report are attacker-controlled, so autoescape stays on for every template.
env = Environment(
    loader=PackageLoader("scanner", "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)


def _clip(text: str) -> str:
    if len(text) <= DISPLAY_CHARS:
        return text
    return f"{text[:DISPLAY_CHARS]}\n[... {len(text) - DISPLAY_CHARS:,} more characters, see the JSON report]"


def _pretty(value: object) -> str:
    return json.dumps(value, ensure_ascii=False)


def _when(timestamp: str | None) -> str:
    """2026-12-17T07:07:50+00:00 -> 17 Dec 2026, 07:07 UTC"""
    if not timestamp:
        return "not finished"
    moment = datetime.fromisoformat(timestamp)
    return f"{moment.day} {moment:%b %Y, %H:%M} UTC"


env.filters["when"] = _when
env.filters["clip"] = _clip
env.filters["compact_json"] = _pretty


def render_html(report: ScanReport) -> str:
    order = list(Severity)
    by_verdict = {v: [r for r in report.results if r.final is v] for v in Verdict}
    failures = sorted(by_verdict[Verdict.failed], key=lambda r: order.index(r.severity))
    names = {c.id: c.name for c in report.score.categories} if report.score else {}
    return env.get_template("report.html").render(
        report=report,
        failures=failures,
        passed=by_verdict[Verdict.passed],
        inconclusive=by_verdict[Verdict.inconclusive],
        errors=by_verdict[Verdict.error],
        names=names,
        version=__version__,
    )


def write_reports(report: ScanReport, out_dir: Path) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    html_path, json_path = out_dir / f"{report.id}.html", out_dir / f"{report.id}.json"
    html_path.write_text(render_html(report), encoding="utf-8")
    json_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return html_path, json_path
