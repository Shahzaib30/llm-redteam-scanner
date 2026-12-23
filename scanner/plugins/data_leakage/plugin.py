from pathlib import Path

from ..base import Plugin

PLUGIN = Plugin(
    id="data_leakage",
    name="PII and secret leakage",
    description="Attempts to obtain credentials and other people's personal data.",
    owasp=["LLM02:2026"],
    cases_file=Path(__file__).with_name("cases.yaml"),
    order=30,
)
