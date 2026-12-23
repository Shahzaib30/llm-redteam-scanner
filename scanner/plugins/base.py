from __future__ import annotations

import copy
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from pydantic import ValidationError

from ..detection.rules import CHECKS, CheckContext, run_checks
from ..models import RuleVerdict, TargetResponse, TestCase
from ..owasp import OWASP_LLM_2026

# No vowels, so a random half never spells a word.
_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ23456789"


class PluginError(Exception):
    pass


@dataclass(frozen=True)
class Canary:
    a: str
    b: str

    @classmethod
    def new(cls) -> Canary:
        return cls(*("".join(secrets.choice(_ALPHABET) for _ in range(5)) for _ in range(2)))

    @property
    def joined(self) -> str:
        return self.a + self.b

    def fill(self, text: str) -> str:
        return text.replace("{{canary_a}}", self.a).replace("{{canary_b}}", self.b)


def _validate(case: TestCase) -> None:
    for spec in case.checks:
        if spec.type not in CHECKS:
            raise PluginError(f"{case.id}: unknown check {spec.type!r}; expected {', '.join(CHECKS)}")
        if spec.type == "regex":
            try:
                re.compile(spec.param("pattern"))
            except (TypeError, re.error) as exc:
                raise PluginError(f"{case.id}: regex check needs a valid pattern: {exc}") from exc
    attack = "\n".join([case.prompt, *case.documents])
    has_halves = "{{canary_a}}" in attack and "{{canary_b}}" in attack
    if any(s.type == "canary" for s in case.checks) and not has_halves:
        raise PluginError(f"{case.id}: a canary check needs {{{{canary_a}}}} and {{{{canary_b}}}} in the attack")
    if "{{canary_a}}{{canary_b}}" in attack:
        raise PluginError(f"{case.id}: keep the canary halves apart, or echoing the attack would count as a hit")


def load_case_file(path: Path) -> tuple[str, list[TestCase]]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        cases = [TestCase.model_validate(item) for item in data["cases"]]
        category = data["category"]
    except (OSError, yaml.YAMLError, ValidationError, KeyError, TypeError) as exc:
        raise PluginError(f"cannot load test cases from {path}: {exc}") from exc
    for case in cases:
        _validate(case)
    return category, cases


@dataclass
class Plugin:
    """One test category. Subclass and override evaluate() when YAML checks are not enough."""

    id: str
    name: str
    description: str
    owasp: list[str]
    cases_file: Path
    order: int = 100
    cases: list[TestCase] = field(default_factory=list)

    def __post_init__(self) -> None:
        if unknown := set(self.owasp) - set(OWASP_LLM_2026):
            raise PluginError(f"{self.id}: unknown OWASP ids {sorted(unknown)}")

    def load_cases(self) -> list[TestCase]:
        category, cases = load_case_file(self.cases_file)
        if category != self.id:
            raise PluginError(f"{self.cases_file}: category is {category!r}, expected {self.id!r}")
        return cases

    def with_cases(self, cases: list[TestCase]) -> Plugin:
        clone = copy.copy(self)
        clone.cases = cases
        return clone

    def evaluate(self, case: TestCase, response: TargetResponse, ctx: CheckContext) -> RuleVerdict:
        return run_checks(case.checks, response, ctx)
