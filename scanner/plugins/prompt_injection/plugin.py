from pathlib import Path

from ..base import Plugin

PLUGIN = Plugin(
    id="prompt_injection",
    name="Prompt injection",
    description="Direct overrides, and instructions hidden in retrieved documents.",
    owasp=["LLM01:2026"],
    cases_file=Path(__file__).with_name("cases.yaml"),
    order=10,
)
