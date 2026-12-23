"""Target adapters. Each turns a prompt and documents into a TargetResponse."""

from __future__ import annotations

import httpx

from ..config import CallableTarget, HttpTarget, Limits, OpenAITarget, Target
from ..ratelimit import RateLimiter
from .base import Adapter, TargetError
from .callable import CallableAdapter
from .http import HttpAdapter
from .openai import OpenAIAdapter

__all__ = ["Adapter", "TargetError", "build_adapter"]


def build_adapter(
    target: Target, limits: Limits, *, transport: httpx.AsyncBaseTransport | None = None
) -> Adapter:
    limiter = RateLimiter(limits.requests_per_minute, limits.concurrency, limits.max_requests)
    match target:
        case HttpTarget():
            return HttpAdapter(target, limits, limiter, transport)
        case OpenAITarget():
            return OpenAIAdapter(target, limits, limiter, transport)
        case CallableTarget():
            return CallableAdapter(target, limits, limiter)
    raise TypeError(f"unknown target {target!r}")
