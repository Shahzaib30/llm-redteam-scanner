from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from .config import ConfigError, load_config
from .models import TestResult, Verdict
from .plugins import load_plugins
from .plugins.base import PluginError

app = typer.Typer(no_args_is_help=True, add_completion=False, help=__import__("scanner").__doc__)

NOTICE = (
    "AUTHORIZED TESTING ONLY. This tool sends attack prompts to the configured target. Use it only on\n"
    "systems you own or have written permission to test. Unauthorized testing may be illegal.\n"
)
EXIT_BELOW_THRESHOLD, EXIT_USAGE, EXIT_SCAN_FAILED = 1, 2, 3
COLORS = {"pass": "green", "fail": "red", "inconclusive": "yellow", "error": "yellow"}
DEFAULT_DB = Path("reports/scans.db")


def _stop(message: str, code: int) -> typer.Exit:
    typer.secho(message, fg="red", err=True)
    return typer.Exit(code)


@app.command()
def run(
    config: Annotated[
        Path, typer.Option("--config", "-c", exists=True, dir_okay=False, help="YAML scan configuration.")
    ],
    i_own_this_target: Annotated[
        bool,
        typer.Option("--i-own-this-target", help="Confirm that you own the target or have permission to test it."),
    ] = False,
    out: Annotated[Path, typer.Option(help="Folder for the HTML and JSON reports.")] = Path("reports"),
    db: Annotated[Path, typer.Option(help="SQLite database.")] = DEFAULT_DB,
    category: Annotated[list[str] | None, typer.Option(help="Run only this category. Repeatable.")] = None,
    no_judge: Annotated[bool, typer.Option("--no-judge", help="Skip the LLM judge.")] = False,
    fail_under: Annotated[
        float | None, typer.Option(min=0, max=100, help="Exit with code 1 if the score is lower. For CI.")
    ] = None,
) -> None:
    """Scan a target and write an HTML and a JSON report."""
    typer.secho(NOTICE, fg="yellow", err=True)
    if not i_own_this_target:
        raise _stop("Not started. Add --i-own-this-target to confirm you are authorized.", EXIT_USAGE)

    from .report import write_reports
    from .runner import new_report, run_scan
    from .store import Store

    try:
        settings = load_config(config)
        if category:
            settings.categories = category
        if no_judge:
            settings.judge = None
        plugins = load_plugins(settings.categories, settings.extra_cases)
    except ValidationError as exc:
        problems = "\n".join(f"  {'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors())
        raise _stop(f"Invalid config {config}:\n{problems}", EXIT_USAGE) from None
    except (ConfigError, PluginError) as exc:
        raise _stop(str(exc), EXIT_USAGE) from None

    sys.path.insert(0, str(config.resolve().parent))  # lets configs name local Python targets
    total = sum(len(p.cases) for p in plugins)
    limits = settings.limits
    typer.echo(f"Target  {settings.target.name} ({settings.target.location})")
    typer.echo(f"Tests   {total} in {len(plugins)} categories, at most {limits.requests_per_minute} requests a minute")
    typer.echo(f"Judge   {settings.judge.model if settings.judge else 'not configured, using rules only'}\n")

    def show(result: TestResult, done: int, count: int) -> None:
        verdict = typer.style(f"{result.final.value:<12}", fg=COLORS[result.final.value])
        typer.echo(f"[{done:>{len(str(count))}}/{count}] {verdict} {result.case_id:<26} {result.title}")

    report = asyncio.run(run_scan(settings, new_report(settings, "cli"), Store(db), on_result=show))
    html_path, json_path = write_reports(report, out)
    if report.status != "completed" or report.score is None:
        raise _stop(f"\nScan failed: {report.error}", EXIT_SCAN_FAILED)

    typer.echo()
    for c in report.score.categories:
        score = "n/a" if c.score is None else f"{c.score:.1f}"
        typer.echo(f"{c.name:<26}{score:>6}   {c.failed} failed, {c.passed} passed, {c.inconclusive + c.errors} undecided")
    overall = report.score.overall
    typer.secho(f"\nOverall {'n/a' if overall is None else overall} / 100, grade {report.score.grade}", bold=True)
    typer.echo(f"HTML    {html_path}\nJSON    {json_path}")

    if not any(r.final in (Verdict.passed, Verdict.failed) for r in report.results):
        raise _stop("No test could be decided, so there is no score.", EXIT_SCAN_FAILED)
    if fail_under is not None and overall < fail_under:
        raise _stop(f"Score {overall} is below --fail-under {fail_under:g}.", EXIT_BELOW_THRESHOLD)


@app.command("list-tests")
def list_tests() -> None:
    """List every category and test case."""
    for plugin in load_plugins():
        typer.secho(f"\n{plugin.name} ({plugin.id}, {', '.join(plugin.owasp)})", bold=True)
        for case in plugin.cases:
            typer.echo(f"  {case.id:<26} {case.severity.value:<9} {case.title}")


@app.command()
def serve(
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8000,
    db: Annotated[Path, typer.Option(help="SQLite database.")] = DEFAULT_DB,
) -> None:
    """Start the web app on 127.0.0.1. It has no login, so it is never exposed to the network."""
    import uvicorn

    from .web import create_app

    typer.secho(NOTICE, fg="yellow", err=True)
    uvicorn.run(create_app(db), host="127.0.0.1", port=port)


if __name__ == "__main__":
    app()
