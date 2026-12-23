"""Local web app: start scans, follow progress, read reports.

Anything that can reach this API can make the machine send requests, so it only answers on
loopback names and only accepts targets that do not run local code.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, model_validator
from starlette.middleware.trustedhost import TrustedHostMiddleware

from .config import CallableTarget, HttpTarget, ScanConfig
from .models import TestResult
from .plugins import load_plugins
from .plugins.base import PluginError
from .report import env, render_html
from .runner import new_report, run_scan
from .store import Store

MAX_RUNNING = 2
REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"
PAGE_CSP = "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'"


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authorized: Literal[True]  # the web version of --i-own-this-target
    config: ScanConfig

    @model_validator(mode="after")
    def _no_local_code_or_files(self) -> ScanRequest:
        target = self.config.target
        if isinstance(target, CallableTarget) or (isinstance(target, HttpTarget) and target.serve_app):
            raise ValueError("targets that run local Python code can only be scanned from the CLI")
        if self.config.extra_cases:
            raise ValueError("extra_cases can only be used from the CLI")
        return self


def create_app(db: Path) -> FastAPI:
    store = Store(db)
    tasks: dict[str, asyncio.Task[Any]] = {}
    progress: dict[str, dict[str, int]] = {}

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        store.mark_interrupted("web")
        yield
        for task in tasks.values():
            task.cancel()
        await asyncio.gather(*tasks.values(), return_exceptions=True)

    app = FastAPI(title="LLM red-team scanner", lifespan=lifespan, docs_url=None, redoc_url=None)
    # Rejects other Host values, which stops DNS rebinding from a web page the user visits.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
    app.mount("/static", StaticFiles(packages=[("scanner", "static")]))

    def load(scan_id: str):
        report = store.get(scan_id)
        if report is None:
            raise HTTPException(404, "No such scan")
        return report

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        page = env.get_template("index.html").render(plugins=load_plugins())
        return HTMLResponse(page, headers={"Content-Security-Policy": PAGE_CSP})

    @app.get("/api/scans")
    def list_scans() -> list[dict]:
        return [row | {"progress": progress.get(row["id"])} for row in store.list()]

    @app.post("/api/scans", status_code=202)
    async def start_scan(body: ScanRequest, request: Request) -> dict[str, str]:
        if len(tasks) >= MAX_RUNNING:
            raise HTTPException(429, f"At most {MAX_RUNNING} scans can run at once")
        try:
            load_plugins(body.config.categories)
        except PluginError as exc:
            raise HTTPException(422, str(exc)) from exc
        report = new_report(body.config, "web")

        def on_result(_: TestResult, done: int, total: int) -> None:
            progress[report.id] = {"done": done, "total": total}

        def finished(task: asyncio.Task[Any]) -> None:
            tasks.pop(report.id, None)
            progress.pop(report.id, None)
            if not task.cancelled():
                task.exception()  # already stored with the scan; mark it as seen

        task = asyncio.create_task(run_scan(body.config, report, store, on_result=on_result))
        tasks[report.id] = task
        task.add_done_callback(finished)
        return {"id": report.id}

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    def html_report(scan_id: str) -> HTMLResponse:
        return HTMLResponse(render_html(load(scan_id)), headers={"Content-Security-Policy": REPORT_CSP})

    @app.get("/api/scans/{scan_id}")
    def json_report(scan_id: str) -> Response:
        return JSONResponse(load(scan_id).model_dump(mode="json"), headers={"X-Content-Type-Options": "nosniff"})

    return app
