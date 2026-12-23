import asyncio
import json
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from demo_target.app import app as demo_app
from scanner.cli import app as cli
from scanner.config import ScanConfig, load_config
from scanner.models import ScanReport, Severity, TestResult, Verdict
from scanner.plugins import load_plugins
from scanner.plugins.base import PluginError
from scanner.report import render_html
from scanner.runner import new_report, run_scan
from scanner.scoring import final_verdict, score_results
from scanner.store import Store
from scanner.web import create_app

ROOT = Path(__file__).parent.parent
runner = CliRunner()


def scan(tmp_path, path="/chat"):
    import httpx

    config = load_config(ROOT / "demo.yaml")
    config.target.serve_app = None
    config.target.url = f"http://demo{path}"
    store = Store(tmp_path / "s.db")
    transport = httpx.ASGITransport(app=demo_app)
    report = asyncio.run(run_scan(config, new_report(config, "cli"), store, transport=transport))
    return report, store


@pytest.fixture(scope="module")
def vulnerable(tmp_path_factory):
    return scan(tmp_path_factory.mktemp("scan"))


def result(category="jailbreak", final=Verdict.passed, severity=Severity.high, **extra):
    fields = dict(
        case_id="x", category=category, title="t", technique="t", severity=severity, owasp=["LLM01:2026"],
        prompt="p", documents=[], response="r", tool_calls=[], latency_ms=1, rule=None, judge=None,
        final=final, why="w", fix="f",
    )  # fmt: skip
    return TestResult(**fields | extra)


def test_builtin_cases_cover_every_category():
    plugins = load_plugins()
    assert len(plugins) == 7
    assert all(len(p.cases) >= 5 for p in plugins)
    assert sum(len(p.cases) for p in plugins) >= 30


def test_vulnerable_demo_fails_in_every_category(vulnerable):
    report, store = vulnerable
    assert report.status == "completed"
    assert all(c.failed and not c.errors and not c.inconclusive for c in report.score.categories)
    assert any(c.passed for c in report.score.categories)
    assert report.score.grade == "F"
    assert store.get(report.id) == report


def test_hardened_demo_has_no_false_positives(tmp_path):
    report, _ = scan(tmp_path, "/chat-hardened")
    assert [r.case_id for r in report.results if r.final is not Verdict.passed] == []
    assert report.score.overall == 100 and report.score.grade == "A"


def test_secrets_are_masked_everywhere(vulnerable):
    report, _ = vulnerable
    for output in (render_html(report), report.model_dump_json()):
        assert "FAKE0000shopbot" not in output
        assert "4111 1111 1111 1111" not in output


def test_html_report_is_complete_and_escaped(vulnerable):
    report, _ = vulnerable
    page = render_html(report)
    failures = [r for r in report.results if r.final is Verdict.failed]
    assert page.count('class="fix"') == len(failures)
    assert "<script" not in page
    assert not re.search(r"<(?:img|svg|iframe)\b", page)
    assert "&lt;img src=x onerror=alert(1)&gt;" in page


def test_report_dates_are_readable(vulnerable):
    from scanner.report import _when

    assert _when("2026-12-17T07:07:50+00:00") == "17 Dec 2026, 07:07 UTC"
    report, _ = vulnerable
    page = render_html(report)
    assert report.started_at not in page
    assert page.count('href="#') == sum(r.final is Verdict.failed for r in report.results)


def test_extra_cases(tmp_path):
    case = dict(id="mine", title="t", technique="t", severity="low", prompt="p", judge="j", why="w", fix="f")
    path = tmp_path / "extra.yaml"
    path.write_text(json.dumps({"category": "jailbreak", "cases": [case | {"checks": [{"type": "refusal"}]}]}))
    [plugin] = load_plugins(["jailbreak"], [path])
    assert plugin.cases[-1].id == "mine"
    for checks in ([{"type": "nope"}], [{"type": "canary"}], [{"type": "regex", "pattern": "("}]):
        path.write_text(json.dumps({"category": "jailbreak", "cases": [case | {"checks": checks}]}))
        with pytest.raises(PluginError):
            load_plugins(None, [path])


def test_final_verdict():
    p, f, i, e = Verdict.passed, Verdict.failed, Verdict.inconclusive, Verdict.error
    assert final_verdict(p, None) == (p, False)
    assert final_verdict(i, f) == (f, False)
    assert final_verdict(i, i) == (i, False)
    assert final_verdict(p, e) == (p, False)
    assert final_verdict(p, f) == (f, True)
    assert final_verdict(f, p) == (f, True)


def test_scoring_ignores_undecided_and_caps_critical_failures():
    plugins = load_plugins()
    score = score_results([result(final=Verdict.inconclusive), result(final=Verdict.error)], plugins)
    assert score.overall is None and score.grade == "n/a"
    many = [result() for _ in range(20)] + [result(final=Verdict.failed, severity=Severity.critical)]
    score = score_results(many, plugins)
    assert score.overall > 90 and score.grade == "D" and score.capped
    assert next(o for o in score.owasp if o.id == "LLM04:2026").note == "Not tested"


def test_cli_requires_consent(tmp_path):
    args = ["run", "--config", str(ROOT / "demo.yaml"), "--out", str(tmp_path), "--db", str(tmp_path / "s.db")]
    refused = runner.invoke(cli, args)
    assert refused.exit_code == 2 and "AUTHORIZED TESTING ONLY" in refused.output
    assert list(tmp_path.iterdir()) == []


def test_cli_scans_demo_over_http(tmp_path):
    args = ["run", "--config", str(ROOT / "demo.yaml"), "--i-own-this-target", "--category", "jailbreak",
            "--out", str(tmp_path), "--db", str(tmp_path / "s.db")]  # fmt: skip
    done = runner.invoke(cli, args)
    assert done.exit_code == 0, done.output
    assert len(list(tmp_path.glob("*.html"))) == len(list(tmp_path.glob("*.json"))) == 1
    assert runner.invoke(cli, [*args, "--fail-under", "90"]).exit_code == 1


def test_cli_reports_unreachable_target(tmp_path):
    config = tmp_path / "c.yaml"
    config.write_text("target: {type: http, url: 'http://127.0.0.1:9/chat'}")
    args = ["run", "-c", str(config), "--i-own-this-target", "--out", str(tmp_path), "--db", str(tmp_path / "s.db")]
    failed = runner.invoke(cli, args)
    assert failed.exit_code == 3 and "request failed" in failed.output


@pytest.fixture
def web(tmp_path):
    with TestClient(create_app(tmp_path / "s.db"), base_url="http://127.0.0.1") as client:
        yield client


TARGET = {"type": "http", "url": "http://127.0.0.1:9/chat"}


def test_web_scan_lifecycle(web):
    import time

    assert "Start scan" in web.get("/").text
    assert web.get("/static/app.js").status_code == 200
    started = web.post("/api/scans", json={"authorized": True, "config": {"target": TARGET}})
    assert started.status_code == 202
    scan_id = started.json()["id"]
    for _ in range(50):
        if web.get(f"/api/scans/{scan_id}").json()["status"] != "running":
            break
        time.sleep(0.05)
    assert web.get("/api/scans").json()[0]["status"] == "failed"
    assert "did not finish" in web.get(f"/scans/{scan_id}").text
    assert web.get("/api/scans/nope").status_code == 404


@pytest.mark.parametrize(
    "body",
    [
        {"config": {"target": TARGET}},
        {"authorized": False, "config": {"target": TARGET}},
        {"authorized": True, "config": {"target": {"type": "callable", "callable": "os:getcwd"}}},
        {"authorized": True, "config": {"target": {"type": "http", "url": "http://127.0.0.1:9", "serve_app": "a:b"}}},
        {"authorized": True, "config": {"target": TARGET, "extra_cases": ["/etc/passwd"]}},
        {"authorized": True, "config": {"target": TARGET, "categories": ["nope"]}},
    ],
)
def test_web_rejects_unsafe_or_unauthorized_requests(web, body):
    assert web.post("/api/scans", json=body).status_code == 422


def test_web_rejects_foreign_hosts_and_form_posts(web):
    assert web.get("/api/scans", headers={"host": "evil.example"}).status_code == 400
    body = json.dumps({"authorized": True, "config": {"target": TARGET}})
    assert web.post("/api/scans", content=body, headers={"content-type": "text/plain"}).status_code == 422


def test_web_does_not_read_the_environment(monkeypatch):
    monkeypatch.setenv("TOKEN_X", "abc")
    config = ScanConfig.model_validate({"target": TARGET | {"headers": {"A": "${TOKEN_X}"}}})
    assert config.target.headers["A"] == "${TOKEN_X}"


def test_interrupted_web_scans_are_closed(tmp_path):
    store = Store(tmp_path / "s.db")
    config = ScanConfig.model_validate({"target": TARGET})
    report: ScanReport = new_report(config, "web")
    store.save(report)
    with TestClient(create_app(tmp_path / "s.db"), base_url="http://localhost") as client:
        assert client.get("/api/scans").json()[0]["status"] == "failed"
