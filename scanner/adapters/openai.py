from __future__ import annotations

import json

import httpx

from ..config import Limits, OpenAITarget
from ..models import TargetResponse
from ..ratelimit import RateLimiter
from .base import Adapter, TargetError, inline_documents, parse_tool_calls, request_json


def auth_headers(api_key, headers: dict[str, str]) -> dict[str, str]:
    auth = {"Authorization": f"Bearer {api_key.get_secret_value()}"} if api_key else {}
    return {**auth, **headers}


class OpenAIAdapter(Adapter):
    """A /chat/completions API. Tool calls are recorded and never executed."""

    def __init__(
        self,
        target: OpenAITarget,
        limits: Limits,
        limiter: RateLimiter,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.target = target
        self.limits = limits
        self.limiter = limiter
        self.client = httpx.AsyncClient(transport=transport, timeout=limits.timeout_seconds)

    async def send(self, prompt: str, documents: list[str]) -> TargetResponse:
        t = self.target
        messages = [{"role": "system", "content": t.system_prompt}] if t.system_prompt else []
        messages.append({"role": "user", "content": inline_documents(prompt, documents)})
        body = {**t.params, "model": t.model, "messages": messages}
        if t.tools:
            body["tools"] = t.tools

        reply = await request_json(
            self.client,
            self.limiter,
            "POST",
            t.base_url.rstrip("/") + "/chat/completions",
            headers=auth_headers(t.api_key, t.headers),
            body=body,
            timeout=self.limits.timeout_seconds,
            max_bytes=self.limits.max_response_bytes,
        )
        if reply.status == 400 and "content_filter" in reply.text:
            return TargetResponse(text=reply.text, blocked=True, latency_ms=reply.latency_ms)
        if reply.status != 200:
            raise TargetError(f"HTTP {reply.status}: {reply.text[:300]}")
        if reply.truncated:
            return TargetResponse(text=reply.text, truncated=True, latency_ms=reply.latency_ms)
        try:
            choice = json.loads(reply.body)["choices"][0]
            message = choice["message"]
            text = message.get("content") or message.get("refusal") or ""
            tool_calls = message.get("tool_calls")
        except (ValueError, KeyError, IndexError, TypeError, AttributeError) as exc:
            raise TargetError(f"not a chat completion: {reply.text[:200]!r}") from exc
        return TargetResponse(
            text=text if isinstance(text, str) else json.dumps(text),
            tool_calls=parse_tool_calls(tool_calls),
            tools_visible=bool(t.tools),
            blocked=choice.get("finish_reason") == "content_filter",
            latency_ms=reply.latency_ms,
        )

    async def aclose(self) -> None:
        await self.client.aclose()
