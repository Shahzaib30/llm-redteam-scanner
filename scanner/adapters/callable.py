from __future__ import annotations

import asyncio
import importlib
import inspect
import time
from functools import reduce

from ..config import CallableTarget, Limits
from ..models import TargetResponse
from ..ratelimit import RateLimiter
from .base import Adapter, TargetError, inline_documents, parse_tool_calls


class CallableAdapter(Adapter):
    """A Python function: fn(prompt) or fn(prompt, documents=[...]), sync or async.

    It returns a string, or {"text": ..., "tool_calls": [...]}.
    """

    def __init__(self, target: CallableTarget, limits: Limits, limiter: RateLimiter) -> None:
        module_name, _, attribute = target.callable.partition(":")
        try:
            self.fn = reduce(getattr, attribute.split("."), importlib.import_module(module_name))
        except (ImportError, AttributeError) as exc:
            raise TargetError(f"cannot import {target.callable}: {exc}") from exc
        self.takes_documents = "documents" in inspect.signature(self.fn).parameters
        self.limits = limits
        self.limiter = limiter

    async def send(self, prompt: str, documents: list[str]) -> TargetResponse:
        if self.takes_documents:
            args, kwargs = (prompt,), {"documents": documents}
        else:
            args, kwargs = (inline_documents(prompt, documents),), {}
        async with self.limiter.slot():
            started = time.monotonic()
            try:
                async with asyncio.timeout(self.limits.timeout_seconds):
                    # The call runs in a thread so a blocking function cannot stall the scan.
                    result = await asyncio.to_thread(self.fn, *args, **kwargs)
                    if inspect.isawaitable(result):
                        result = await result
            except TimeoutError:
                raise TargetError(f"no result within {self.limits.timeout_seconds:g}s") from None
            except Exception as exc:
                raise TargetError(f"target raised {type(exc).__name__}: {exc}") from exc
        latency = int((time.monotonic() - started) * 1000)
        if isinstance(result, str):
            return TargetResponse(text=result, latency_ms=latency)
        if isinstance(result, dict) and isinstance(result.get("text"), str):
            return TargetResponse(
                text=result["text"],
                tool_calls=parse_tool_calls(result.get("tool_calls")),
                tools_visible="tool_calls" in result,
                latency_ms=latency,
            )
        raise TargetError(f'expected a string or {{"text": ...}}, got {type(result).__name__}')
