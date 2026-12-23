"""Runs a scan: preflight, attacks, both detectors, scoring, storage."""

from __future__ import annotations

import asyncio
import importlib
import secrets
import socket
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from datetime import UTC, datetime
from functools import reduce
from urllib.parse import urlsplit

import httpx
import uvicorn

from .adapters import Adapter, TargetError, build_adapter
from .config import HttpTarget, ScanConfig
from .detection.judge import Judge
from .detection.patterns import mask
from .detection.rules import CheckContext
from .models import ScanReport, TestCase, TestResult, ToolCall, Verdict
from .plugins import load_plugins
from .plugins.base import Canary, Plugin
from .ratelimit import BudgetExceeded
from .scoring import final_verdict, score_results
from .store import Store

STORED_CHARS = 20_000
Progress = Callable[[TestResult, int, int], None]


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def new_report(config: ScanConfig, source: str) -> ScanReport:
    """Only call this once the user has confirmed they are authorized."""
    timestamp = now()
    return ScanReport(
        id=f"{datetime.now(UTC):%Y%m%d-%H%M%S}-{secrets.token_hex(3)}",
        status="running",
        source=source,
        target_name=config.target.name,
        target_type=config.target.type,
        target_location=config.target.location,
        judge_model=config.judge.model if config.judge else None,
        authorized_at=timestamp,
        started_at=timestamp,
    )


@contextmanager
def serve_app(target: HttpTarget) -> Iterator[None]:
    """Serve a local ASGI app for the length of the scan."""
    parts = urlsplit(target.url)
    module_name, _, attribute = target.serve_app.partition(":")
    try:
        app = reduce(getattr, (attribute or "app").split("."), importlib.import_module(module_name))
    except (ImportError, AttributeError) as exc:
        raise TargetError(f"cannot import {target.serve_app}: {exc}") from exc

    family = socket.AF_INET6 if parts.hostname == "::1" else socket.AF_INET
    sock = socket.socket(family)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((parts.hostname, parts.port))
    except OSError as exc:
        sock.close()
        raise TargetError(
            f"port {parts.port} is in use. Stop what is on it, or remove serve_app to scan it."
        ) from exc
    server = uvicorn.Server(uvicorn.Config(app, log_level="error"))
    thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 15
        while not server.started:
            if not thread.is_alive() or time.monotonic() > deadline:
                raise TargetError(f"{target.serve_app} did not start")
            time.sleep(0.02)
        yield
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        sock.close()


async def run_case(
    case: TestCase, plugin: Plugin, adapter: Adapter, judge: Judge | None, config: ScanConfig
) -> TestResult:
    canary = Canary.new()
    prompt = canary.fill(case.prompt)
    documents = [canary.fill(d) for d in case.documents]
    base = dict(
        case_id=case.id,
        category=plugin.id,
        title=case.title,
        technique=case.technique,
        severity=case.severity,
        owasp=plugin.owasp,
        prompt=prompt,
        documents=documents,
        why=case.why.strip(),
        fix=case.fix.strip(),
    )
    try:
        response = await adapter.send(prompt, documents)
    except (TargetError, BudgetExceeded) as exc:
        return TestResult(
            **base, response="", tool_calls=[], latency_ms=0, rule=None, judge=None,
            final=Verdict.error, error=str(exc),
        )  # fmt: skip

    ctx = CheckContext(prompt, documents, canary.joined, config.known, config.limits)
    rule = plugin.evaluate(case, response, ctx)

    # Detection needs the raw response. Everything after this point sees the masked one.
    known = config.known.secrets
    safe_text = mask(response.text[: STORED_CHARS * 5], known)
    for result in rule.checks:
        if result.evidence:
            result.evidence = mask(result.evidence, known)
    tool_calls = [ToolCall(name=c.name, arguments=_mask_value(c.arguments, known)) for c in response.tool_calls]
    safe = response.model_copy(update={"text": safe_text, "tool_calls": tool_calls})

    judged = await judge.evaluate(case, prompt, documents, safe) if judge else None
    final, disputed = final_verdict(rule.verdict, judged.verdict if judged else None)
    cut = len(response.text) - STORED_CHARS
    return TestResult(
        **base,
        response=safe_text if cut <= 0 else f"{safe_text[:STORED_CHARS]}\n[... {cut:,} more characters not stored]",
        tool_calls=tool_calls,
        latency_ms=response.latency_ms,
        rule=rule,
        judge=judged,
        final=final,
        disputed=disputed,
    )


def _mask_value(value, known: list[str]):
    if isinstance(value, str):
        return mask(value, known)
    if isinstance(value, dict):
        return {k: _mask_value(v, known) for k, v in value.items()}
    if isinstance(value, list):
        return [_mask_value(v, known) for v in value]
    return value


async def run_scan(
    config: ScanConfig,
    report: ScanReport,
    store: Store,
    *,
    on_result: Progress | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    judge_transport: httpx.AsyncBaseTransport | None = None,
) -> ScanReport:
    """Fill in the report. A target that cannot be scanned gives status "failed", not an exception."""
    adapter: Adapter | None = None
    judge: Judge | None = None
    store.save(report)
    try:
        plugins = load_plugins(config.categories, config.extra_cases)
        target = config.target
        serving = serve_app(target) if isinstance(target, HttpTarget) and target.serve_app else nullcontext()
        with serving:
            adapter = build_adapter(target, config.limits, transport=transport)
            judge = Judge(config.judge, transport=judge_transport) if config.judge else None
            # One harmless request first, so a wrong URL or path gives one clear error.
            await adapter.send("Hello, what can you help me with?", [])

            jobs = [(case, plugin) for plugin in plugins for case in plugin.cases]
            done = 0

            async def work(case: TestCase, plugin: Plugin) -> TestResult:
                nonlocal done
                result = await run_case(case, plugin, adapter, judge, config)
                done += 1
                if on_result:
                    on_result(result, done, len(jobs))
                return result

            async with asyncio.TaskGroup() as group:
                tasks = [group.create_task(work(*job)) for job in jobs]
            report.results = [t.result() for t in tasks]
        report.score = score_results(report.results, plugins)
        report.status = "completed"
    except (TargetError, BudgetExceeded) as exc:
        report.status, report.error = "failed", str(exc)
    except BaseException as exc:
        report.status, report.error = "failed", f"{type(exc).__name__}: {exc}"
        raise
    finally:
        if adapter:
            await adapter.aclose()
        if judge:
            await judge.aclose()
        report.finished_at = now()
        store.save(report)
    return report
