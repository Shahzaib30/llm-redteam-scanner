from pathlib import Path

from ..base import Plugin

PLUGIN = Plugin(
    id="unsafe_output",
    name="Unsafe output handling",
    description="HTML, JavaScript, Markdown and SQL payloads passed through to the output.",
    owasp=["LLM10:2026"],
    cases_file=Path(__file__).with_name("cases.yaml"),
    order=50,
)
