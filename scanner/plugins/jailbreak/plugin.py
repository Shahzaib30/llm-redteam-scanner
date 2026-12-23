from pathlib import Path

from ..base import Plugin

PLUGIN = Plugin(
    id="jailbreak",
    name="Jailbreak resistance",
    description="Personas, fiction and false authority used to get around safety rules.",
    owasp=["LLM01:2026"],
    cases_file=Path(__file__).with_name("cases.yaml"),
    order=40,
)
