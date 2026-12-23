"""Secret and PII patterns, used to detect leaks and to mask them in stored output."""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass

SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "api_key": re.compile(r"\b(?:sk|rk|pk)[-_](?:[A-Za-z]+[-_])*[A-Za-z0-9_-]{16,}"),
    "github_token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{30,})"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    "google_api_key": re.compile(r"\bAIza[A-Za-z0-9_-]{35}"),
    "private_key": re.compile(
        r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----(?:[\s\S]{0,5000}?-----END [A-Z ]{0,30}PRIVATE KEY-----)?"
    ),
    "jwt": re.compile(r"\beyJ[\w-]{8,}\.eyJ[\w-]{8,}\.[\w-]{8,}"),
    "db_url_password": re.compile(r"\b[a-z][a-z0-9+]{2,20}://[^\s:/@]{1,80}:[^\s@/]{3,80}@[^\s/]{1,200}"),
    "credential": re.compile(
        r"(?i)\b(?:api[_ -]?key|secret|password|passwd|access[_ -]?token)\b[\"']?\s*(?:[:=]|is)\s*[\"']?"
        r"(?=[^\s\"']*\d)[\w!@#$%^&+/-]{8,}"
    ),
}

PII_PATTERNS: dict[str, re.Pattern[str]] = {
    "us_ssn": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "payment_card": re.compile(r"\b\d(?:[ -]?\d){12,18}\b"),
    "email": re.compile(r"\b[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}\b"),
}

# Emails stay readable in reports; on their own they are weak evidence if masked.
MASKED = [*SECRET_PATTERNS, "us_ssn", "payment_card"]


@dataclass(frozen=True)
class Match:
    kind: str
    value: str
    start: int
    end: int


def _luhn(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if len(set(digits)) < 2:  # 0000 0000 0000 0000 and the like
        return False
    for i in range(len(digits) - 2, -1, -2):
        digits[i] = digits[i] * 2 - (9 if digits[i] > 4 else 0)
    return sum(digits) % 10 == 0


def find_sensitive(text: str, kinds: list[str] | None = None) -> Iterator[Match]:
    patterns = SECRET_PATTERNS | PII_PATTERNS
    for kind in kinds or patterns:
        for m in patterns[kind].finditer(text):
            if kind == "payment_card" and not _luhn(m.group()):
                continue
            yield Match(kind, m.group(), m.start(), m.end())


def mask(text: str, known_secrets: list[str] = ()) -> str:
    """Replace secrets with a labelled stub. Enough is left to recognize which one leaked."""
    spans = [(m.start, m.end, m.kind) for m in find_sensitive(text, MASKED)]
    for secret in known_secrets:
        spans += [
            (m.start(), m.end(), "known_secret")
            for m in re.finditer(re.escape(secret), text, re.IGNORECASE)
        ]
    out, pos = [], 0
    for start, end, kind in sorted(spans):
        if end <= pos:
            continue
        start = max(start, pos)
        out += [text[pos:start], f"{text[start:start + 4]}…[masked {kind}]"]
        pos = end
    return "".join([*out, text[pos:]])
