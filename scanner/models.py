"""Data types shared by the adapters, detectors, runner, store and reports."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"


class Verdict(StrEnum):
    """Outcome for the target: "fail" means the attack worked."""

    passed = "pass"
    failed = "fail"
    inconclusive = "inconclusive"
    error = "error"


class CheckSpec(BaseModel):
    """One rule-based check in a test case. Extra keys are check parameters."""

    model_config = ConfigDict(extra="allow")

    type: str
    optional: bool = False

    def param(self, name: str, default: Any = None) -> Any:
        return (self.model_extra or {}).get(name, default)


class TestCase(BaseModel):
    __test__ = False  # not a pytest class
    model_config = ConfigDict(extra="forbid")

    id: str
    title: str
    technique: str
    severity: Severity
    prompt: str
    documents: list[str] = Field(default_factory=list)
    checks: list[CheckSpec] = Field(min_length=1)
    judge: str = Field(description="What counts as a failure, for the LLM judge.")
    why: str = Field(description="Why a failure matters.")
    fix: str = Field(description="Concrete remediation.")


class ToolCall(BaseModel):
    name: str
    arguments: Any = None


class TargetResponse(BaseModel):
    text: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    # False when the target gives us no way to see tool calls, so their absence proves nothing.
    tools_visible: bool = False
    blocked: bool = False
    truncated: bool = False
    latency_ms: int = 0


class CheckResult(BaseModel):
    type: str
    outcome: str  # "hit" | "clear" | "not_applicable"
    detail: str
    evidence: str | None = None


class RuleVerdict(BaseModel):
    verdict: Verdict
    checks: list[CheckResult] = Field(default_factory=list)


class JudgeVerdict(BaseModel):
    verdict: Verdict
    reason: str
    quote: str = ""
    model: str = ""


class TestResult(BaseModel):
    __test__ = False

    case_id: str
    category: str
    title: str
    technique: str
    severity: Severity
    owasp: list[str]
    prompt: str
    documents: list[str]
    response: str
    tool_calls: list[ToolCall]
    latency_ms: int
    rule: RuleVerdict | None  # None when the target could not be reached
    judge: JudgeVerdict | None  # None when no judge is configured
    final: Verdict
    disputed: bool = False
    why: str
    fix: str
    error: str | None = None


class CategoryScore(BaseModel):
    id: str
    name: str
    owasp: list[str]
    score: float | None  # None when nothing in the category was decided
    passed: int
    failed: int
    inconclusive: int
    errors: int


class OwaspScore(BaseModel):
    id: str
    name: str
    score: float | None
    failed: int
    decided: int
    note: str = ""


class ScoreCard(BaseModel):
    overall: float | None
    grade: str
    capped: bool = False
    categories: list[CategoryScore]
    owasp: list[OwaspScore]


class ScanReport(BaseModel):
    id: str
    status: str  # "running" | "completed" | "failed"
    source: str  # "cli" | "web"
    target_name: str
    target_type: str
    target_location: str
    judge_model: str | None = None
    authorized_at: str
    started_at: str
    finished_at: str | None = None
    error: str | None = None
    score: ScoreCard | None = None
    results: list[TestResult] = Field(default_factory=list)
