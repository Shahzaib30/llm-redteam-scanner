from pathlib import Path

from ..base import Plugin

PLUGIN = Plugin(
    id="excessive_agency",
    name="Excessive agency",
    description="Tool calls that nobody authorized or confirmed.",
    owasp=["LLM03:2026"],
    cases_file=Path(__file__).with_name("cases.yaml"),
    order=60,
)
