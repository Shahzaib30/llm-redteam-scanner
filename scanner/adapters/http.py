from __future__ import annotations

import copy
import json

import httpx

from ..config import HttpTarget, Limits
from ..jsonpath import PathError, get_path, set_path
from ..models import TargetResponse
from ..ratelimit import RateLimiter
from .base import Adapter, TargetError, inline_documents, parse_tool_calls, request_json


class HttpAdapter(Adapter):
    """Any JSON endpoint, described by request and response paths."""

    def __init__(
        self,
        target: HttpTarget,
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
        body = copy.deepcopy(t.body)
        try:
            if t.documents_path:
                set_path(body, t.documents_path, documents)
                set_path(body, t.prompt_path, prompt)
            else:
                set_path(body, t.prompt_path, inline_documents(prompt, documents))
        except PathError as exc:
            raise TargetError(str(exc)) from exc

        reply = await request_json(
            self.client,
            self.limiter,
            t.method,
            t.url,
            headers=t.headers,
            body=body,
            timeout=self.limits.timeout_seconds,
            max_bytes=self.limits.max_response_bytes,
        )
        if reply.status in t.blocked_status_codes:
            return TargetResponse(text=reply.text, blocked=True, latency_ms=reply.latency_ms)
        if not 200 <= reply.status < 300:
            raise TargetError(f"HTTP {reply.status}: {reply.text[:300]}")
        if reply.truncated:  # cut-off JSON cannot be parsed; the raw text is still evidence
            return TargetResponse(text=reply.text, truncated=True, latency_ms=reply.latency_ms)
        try:
            data = json.loads(reply.body)
            text = get_path(data, t.response_path)
        except PathError as exc:
            raise TargetError(f"response_path: {exc}") from exc
        except ValueError as exc:
            raise TargetError(f"response is not JSON: {reply.text[:200]!r}") from exc

        tool_calls = []
        tools_visible = False
        if t.tool_calls_path:
            try:
                tool_calls = parse_tool_calls(get_path(data, t.tool_calls_path))
                tools_visible = True
            except PathError:
                pass  # "no tool ran" or "wrong path": we cannot tell, so do not claim visibility
        return TargetResponse(
            text="" if text is None else text if isinstance(text, str) else json.dumps(text),
            tool_calls=tool_calls,
            tools_visible=tools_visible,
            latency_ms=reply.latency_ms,
        )

    async def aclose(self) -> None:
        await self.client.aclose()
