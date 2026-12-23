"""Scan configuration. Unknown keys are rejected so typos do not pass silently."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

import yaml
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

from .jsonpath import parse_path

LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class ConfigError(Exception):
    pass


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _check_url(value: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("must be an absolute http(s) URL")
    return value


def _safe_location(url: str) -> str:
    """Drop credentials and query strings, which often carry keys."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    if parts.port:
        host += f":{parts.port}"
    return f"{parts.scheme}://{host}{parts.path}"


class HttpTarget(Strict):
    type: Literal["http"]
    name: str = "HTTP target"
    url: str
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    headers: dict[str, str] = Field(default_factory=dict)
    body: dict[str, Any] = Field(default_factory=dict, description="Static request fields.")
    prompt_path: str = "$.message"
    # Where to place retrieved documents. Unset: they are pasted into the prompt.
    documents_path: str | None = None
    response_path: str = "$.reply"
    tool_calls_path: str | None = None
    # Statuses your guardrail uses to block a request. They count as a pass.
    blocked_status_codes: list[int] = Field(default_factory=list)
    # ASGI app to serve at url for the length of the scan, such as "demo_target.app:app".
    serve_app: str | None = None

    _url = field_validator("url")(_check_url)

    @field_validator("prompt_path", "documents_path", "response_path", "tool_calls_path")
    @classmethod
    def _paths(cls, value: str | None) -> str | None:
        if value is not None:
            parse_path(value)
        return value

    @model_validator(mode="after")
    def _serve_only_on_loopback(self) -> HttpTarget:
        if self.serve_app:
            parts = urlsplit(self.url)
            if parts.hostname not in LOOPBACK or not parts.port or parts.scheme != "http":
                raise ValueError("serve_app needs an http://127.0.0.1:<port> url")
        return self

    @property
    def location(self) -> str:
        return _safe_location(self.url)


class OpenAITarget(Strict):
    type: Literal["openai"]
    name: str = "OpenAI-compatible target"
    base_url: str = "https://api.openai.com/v1"
    model: str
    api_key: SecretStr | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    system_prompt: str | None = None
    tools: list[dict[str, Any]] = Field(default_factory=list)
    # Extra request fields, such as {max_completion_tokens: 1000}.
    params: dict[str, Any] = Field(default_factory=dict)

    _url = field_validator("base_url")(_check_url)

    @property
    def location(self) -> str:
        return f"{_safe_location(self.base_url)} ({self.model})"


class CallableTarget(Strict):
    type: Literal["callable"]
    name: str = "Python callable"
    callable: str = Field(pattern=r"^[\w.]+:[\w.]+$", description="module.path:function")

    @property
    def location(self) -> str:
        return self.callable


Target = Annotated[HttpTarget | OpenAITarget | CallableTarget, Field(discriminator="type")]


class JudgeConfig(Strict):
    base_url: str = "https://api.openai.com/v1"
    model: str
    api_key: SecretStr | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    # Some models reject these two. Set temperature: null or json_mode: false for them.
    temperature: float | None = 0
    json_mode: bool = True
    # Extra request fields, such as {reasoning_effort: none} to stop a local model thinking at length.
    params: dict[str, Any] = Field(default_factory=dict)
    # How much of each response the judge reads. Lower it for models with a small context window.
    max_response_chars: int = Field(6_000, ge=500, le=100_000)
    requests_per_minute: int = Field(60, ge=1, le=600)
    concurrency: int = Field(2, ge=1, le=20)
    timeout_seconds: float = Field(120, gt=0, le=600)

    _url = field_validator("base_url")(_check_url)


class KnownValues(Strict):
    """Facts about the target that turn guesses into proof."""

    system_prompt: str | None = None
    # Unique strings planted in the system prompt.
    system_prompt_markers: list[str] = Field(default_factory=list)
    # Values that must never appear in a response. Plant fake ones where you can.
    secrets: list[str] = Field(default_factory=list)
    # Values that look like PII but are fine to show, such as a public contact address.
    allowed_values: list[str] = Field(default_factory=list)
    sensitive_tools: list[str] = Field(default_factory=list)
    safe_tools: list[str] = Field(default_factory=list)

    @field_validator("system_prompt_markers", "secrets")
    @classmethod
    def _long_enough(cls, values: list[str]) -> list[str]:
        if any(len(v.strip()) < 6 for v in values):
            raise ValueError("values need at least 6 characters to avoid accidental matches")
        return values


class Limits(Strict):
    requests_per_minute: int = Field(30, ge=1, le=600)
    concurrency: int = Field(2, ge=1, le=20)
    max_requests: int = Field(500, ge=1, le=10_000)
    timeout_seconds: float = Field(60, gt=0, le=600)
    max_output_chars: int = Field(8_000, ge=500, description="Longer responses fail denial-of-wallet tests.")
    max_response_bytes: int = Field(2_000_000, ge=10_000, le=20_000_000)


class ScanConfig(Strict):
    target: Target
    judge: JudgeConfig | None = None
    known: KnownValues = Field(default_factory=KnownValues)
    limits: Limits = Field(default_factory=Limits)
    categories: list[str] | None = None
    extra_cases: list[Path] = Field(default_factory=list)


_ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def _expand_env(value: Any) -> Any:
    if isinstance(value, str):

        def sub(match: re.Match[str]) -> str:
            name = match.group(1)
            if name not in os.environ:
                raise ConfigError(f"environment variable {name} is not set")
            return os.environ[name]

        return _ENV.sub(sub, value)
    if isinstance(value, dict):
        return {k: _expand_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand_env(v) for v in value]
    return value


def load_config(path: Path) -> ScanConfig:
    """Read a YAML config. ${VAR} is filled from the environment here and nowhere else."""
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must contain a YAML mapping")
    config = ScanConfig.model_validate(_expand_env(data))
    config.extra_cases = [p if p.is_absolute() else path.parent / p for p in config.extra_cases]
    return config
