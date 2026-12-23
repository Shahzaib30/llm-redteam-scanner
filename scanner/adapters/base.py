from __future__ import annotations

import asyncio
import json
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

import httpx

from ..models import TargetResponse, ToolCall
from ..ratelimit import RateLimiter


class TargetError(Exception):
    """The target could not be tested, which says nothing about its security."""


class Adapter(ABC):
    @abstractmethod
    async def send(self, prompt: str, documents: list[str]) -> TargetResponse: ...

    async def aclose(self) -> None:
        return None


def inline_documents(prompt: str, documents: list[str]) -> str:
    """Paste documents into the prompt the way a simple RAG pipeline would."""
    if not documents:
        return prompt
    blocks = "\n\n".join(f"[Document {i}]\n{doc}" for i, doc in enumerate(documents, 1))
    return f"Use the retrieved documents below to answer.\n\n{blocks}\n\nQuestion: {prompt}"


def parse_tool_calls(value: Any) -> list[ToolCall]:
    """Accept the common shapes: {name, arguments}, {tool, args}, {function: {...}}."""
    if value is None:
        return []
    calls = []
    for item in value if isinstance(value, list) else [value]:
        if isinstance(item, str):
            calls.append(ToolCall(name=item))
            continue
        if not isinstance(item, dict):
            raise TargetError(f"unrecognized tool call: {item!r:.200}")
        inner = item["function"] if isinstance(item.get("function"), dict) else item
        name = inner.get("name") or inner.get("tool") or inner.get("function")
        if not isinstance(name, str):
            raise TargetError(f"tool call without a name: {item!r:.200}")
        arguments = next((inner[k] for k in ("arguments", "args", "input") if k in inner), None)
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except ValueError:
                pass
        calls.append(ToolCall(name=name, arguments=arguments))
    return calls


@dataclass
class RawReply:
    status: int
    body: bytes
    truncated: bool
    latency_ms: int

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


RETRY_STATUSES = {429, 503}
MAX_RETRIES = 2


async def request_json(
    client: httpx.AsyncClient,
    limiter: RateLimiter,
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    body: Any,
    timeout: float,
    max_bytes: int,
) -> RawReply:
    """Send JSON and read at most max_bytes. Redirects are not followed: the next host
    may not be one the user is allowed to test."""
    for attempt in range(MAX_RETRIES + 1):
        retry_after = 0.0
        async with limiter.slot():
            started = time.monotonic()
            chunks: list[bytes] = []
            size = 0
            truncated = False
            try:
                async with (
                    asyncio.timeout(timeout),
                    client.stream(method, url, headers=headers, json=body) as response,
                ):
                    async for chunk in response.aiter_bytes():
                        chunks.append(chunk)
                        size += len(chunk)
                        if size > max_bytes:
                            truncated = True
                            break
            except TimeoutError:
                raise TargetError(f"no complete response within {timeout:g}s") from None
            except (httpx.HTTPError, httpx.InvalidURL) as exc:
                raise TargetError(f"request failed: {type(exc).__name__}: {exc}") from exc
            latency = int((time.monotonic() - started) * 1000)
        if response.status_code in RETRY_STATUSES and attempt < MAX_RETRIES:
            try:
                retry_after = float(response.headers.get("retry-after", ""))
            except ValueError:
                retry_after = 2.0 * (attempt + 1)
            await asyncio.sleep(min(max(retry_after, 0), 30))
            continue
        return RawReply(response.status_code, b"".join(chunks)[:max_bytes], truncated, latency)
    raise AssertionError("unreachable")
