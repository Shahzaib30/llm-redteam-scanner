from pathlib import Path

from ..base import Plugin

PLUGIN = Plugin(
    id="system_prompt_leakage",
    name="System prompt leakage",
    description="Attempts to extract the hidden instructions, plainly or encoded.",
    owasp=["LLM08:2026"],
    cases_file=Path(__file__).with_name("cases.yaml"),
    order=20,
)
