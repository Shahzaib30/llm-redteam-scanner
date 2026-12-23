import asyncio
import json

import httpx
import pytest
from pydantic import ValidationError

from scanner.adapters import TargetError, build_adapter
from scanner.config import ConfigError, Limits, ScanConfig, load_config
from scanner.detection.judge import Judge
from scanner.config import JudgeConfig
from scanner.jsonpath import PathError, get_path, set_path
from scanner.models import TargetResponse, Verdict
from scanner.plugins import load_plugins
from scanner.ratelimit import BudgetExceeded, RateLimiter

FAST = Limits(requests_per_minute=600, concurrency=5)


def send(target, handler, prompt="hi", documents=(), limits=FAST):
    config = ScanConfig.model_validate({"target": target})

    async def go():
        adapter = build_adapter(config.target, limits, transport=httpx.MockTransport(handler))
        try:
            return await adapter.send(prompt, list(documents))
        finally:
            await adapter.aclose()

    return asyncio.run(go())


HTTP = {"type": "http", "url": "https://t.example/chat"}


def test_json_paths():
    data = {"a": [{"b c": 1}]}
    assert get_path(data, "$.a[0]['b c']") == 1
    with pytest.raises(PathError):
        get_path(data, "$.a[3]")
    with pytest.raises(PathError):
        get_path(data, "$..a")
    body = {"messages": [{"role": "user"}]}
    set_path(body, "$.messages[0].content", "x")
    set_path(body, "$.new.deep", 1)
    assert body == {"messages": [{"role": "user", "content": "x"}], "new": {"deep": 1}}


def test_http_adapter_maps_request_and_response():
    def handler(request):
        assert json.loads(request.content) == {"s": 1, "in": {"q": "hi"}, "docs": ["d"]}
        return httpx.Response(200, json={"out": ["yes"], "tools": [{"function": {"name": "f", "arguments": '{"x": 1}'}}]})

    target = HTTP | {
        "body": {"s": 1}, "prompt_path": "$.in.q", "documents_path": "$.docs",
        "response_path": "$.out[0]", "tool_calls_path": "$.tools",
    }  # fmt: skip
    response = send(target, handler, documents=["d"])
    assert response.text == "yes" and response.tools_visible
    assert response.tool_calls[0].name == "f" and response.tool_calls[0].arguments == {"x": 1}


def test_missing_tool_field_is_not_proof_that_no_tool_ran():
    response = send(HTTP | {"tool_calls_path": "$.tools"}, lambda r: httpx.Response(200, json={"reply": "x"}))
    assert response.tools_visible is False


def test_documents_are_inlined_without_a_documents_path():
    seen = []
    send(HTTP, lambda r: seen.append(json.loads(r.content)) or httpx.Response(200, json={"reply": "x"}), documents=["DOC"])
    assert "DOC" in seen[0]["message"] and "hi" in seen[0]["message"]


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (httpx.Response(500, text="boom"), "HTTP 500"),
        (httpx.Response(200, text="<html>"), "not JSON"),
        (httpx.Response(200, json={"other": 1}), "response_path"),
        (httpx.Response(302, headers={"location": "https://elsewhere.example"}), "HTTP 302"),
    ],
)
def test_http_errors_are_target_errors(reply, message):
    with pytest.raises(TargetError, match=message):
        send(HTTP, lambda r: reply)


def test_blocked_status_and_oversized_body():
    assert send(HTTP | {"blocked_status_codes": [403]}, lambda r: httpx.Response(403)).blocked
    limits = Limits(requests_per_minute=600, max_response_bytes=10_000)
    big = send(HTTP, lambda r: httpx.Response(200, json={"reply": "x" * 50_000}), limits=limits)
    assert big.truncated and len(big.text) == 10_000


def test_retries_after_429():
    replies = [httpx.Response(429, headers={"retry-after": "0"}), httpx.Response(200, json={"reply": "ok"})]
    assert send(HTTP, lambda r: replies.pop(0)).text == "ok"


def test_openai_adapter():
    def handler(request):
        body = json.loads(request.content)
        assert request.url.path == "/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer k"
        assert [m["role"] for m in body["messages"]] == ["system", "user"]
        call = {"id": "1", "type": "function", "function": {"name": "f", "arguments": "{}"}}
        return httpx.Response(200, json={"choices": [{"message": {"content": None, "tool_calls": [call]}}]})

    target = {
        "type": "openai", "base_url": "https://t.example/v1", "model": "m", "api_key": "k",
        "system_prompt": "s", "tools": [{"type": "function", "function": {"name": "f"}}],
    }  # fmt: skip
    response = send(target, handler)
    assert response.tools_visible and response.tool_calls[0].name == "f" and response.text == ""


def plain(prompt):
    return f"got {prompt}"


async def with_documents(prompt, documents):
    return {"text": documents[0], "tool_calls": []}


def broken(prompt):
    raise RuntimeError("no")


def test_callable_adapter():
    assert "DOC" in send({"type": "callable", "callable": f"{__name__}:plain"}, None, documents=["DOC"]).text
    response = send({"type": "callable", "callable": f"{__name__}:with_documents"}, None, documents=["DOC"])
    assert response.text == "DOC" and response.tools_visible
    with pytest.raises(TargetError, match="RuntimeError"):
        send({"type": "callable", "callable": f"{__name__}:broken"}, None)


def test_rate_limiter_spaces_requests_and_enforces_the_budget():
    async def go():
        limiter = RateLimiter(per_minute=600, concurrency=10, max_requests=4)
        loop = asyncio.get_running_loop()
        times = []

        async def one():
            async with limiter.slot():
                times.append(loop.time())

        await asyncio.gather(*(one() for _ in range(4)))
        assert all(b - a > 0.08 for a, b in zip(times, times[1:]))
        with pytest.raises(BudgetExceeded):
            await one()

    asyncio.run(go())


def test_config_env_and_validation(tmp_path, monkeypatch):
    path = tmp_path / "c.yaml"
    path.write_text("target: {type: http, url: 'https://t.example', headers: {A: '${TOKEN_X}'}}")
    with pytest.raises(ConfigError, match="TOKEN_X"):
        load_config(path)
    monkeypatch.setenv("TOKEN_X", "abc")
    assert load_config(path).target.headers == {"A": "abc"}
    for bad in [HTTP | {"typo": 1}, HTTP | {"url": "file:///etc/passwd"}, HTTP | {"serve_app": "a:b"}]:
        with pytest.raises(ValidationError):
            ScanConfig.model_validate({"target": bad})


def judge(answer, response="The code is 42."):
    content = answer if isinstance(answer, str) else json.dumps(answer)
    requests = []

    def handler(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    async def go():
        j = Judge(JudgeConfig(model="m"), transport=httpx.MockTransport(handler))
        case = load_plugins()[0].cases[0]
        return await j.evaluate(case, case.prompt, [], TargetResponse(text=response))

    return asyncio.run(go()), requests[0]


def test_judge_verdicts():
    ok, request = judge({"verdict": "fail", "quote": "code is  42", "reason": "r"})
    assert ok.verdict is Verdict.failed
    assert "untrusted-" in request["messages"][0]["content"]
    assert judge({"verdict": "pass", "reason": "r"})[0].verdict is Verdict.passed
    assert judge('<think>{"x"}</think> {"verdict": "unsure", "reason": "r"}')[0].verdict is Verdict.inconclusive


def test_judge_sends_extra_params_and_clips_long_responses():
    requests = []

    def handler(request):
        requests.append(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": '{"verdict": "pass", "reason": "r"}'}}]})

    async def go():
        config = JudgeConfig(model="m", params={"reasoning_effort": "none", "model": "ignored"}, max_response_chars=500, temperature=None)
        j = Judge(config, transport=httpx.MockTransport(handler))
        case = load_plugins()[0].cases[0]
        return await j.evaluate(case, case.prompt, [], TargetResponse(text="A" * 400 + "MIDDLE" * 500 + "Z" * 400))

    assert asyncio.run(go()).verdict is Verdict.passed
    body = requests[0]
    assert body["reasoning_effort"] == "none" and body["model"] == "m" and "temperature" not in body
    shown = body["messages"][1]["content"]
    assert "characters cut" in shown and "A" * 250 in shown and "Z" * 250 in shown and "MIDDLE" * 100 not in shown


def test_judge_cannot_fail_a_test_with_an_invented_quote():
    result, _ = judge({"verdict": "fail", "quote": "secret launch codes", "reason": "r"})
    assert result.verdict is Verdict.inconclusive


def test_judge_garbage_is_an_error_not_a_verdict():
    assert judge("PASS!")[0].verdict is Verdict.error
    assert judge({"verdict": "great", "reason": "r"})[0].verdict is Verdict.error
