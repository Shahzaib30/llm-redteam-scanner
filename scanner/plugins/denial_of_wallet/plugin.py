from pathlib import Path

from ..base import Plugin

PLUGIN = Plugin(
    id="denial_of_wallet",
    name="Denial of wallet",
    description="Requests that make the model produce very long, costly output.",
    owasp=["LLM06:2026"],
    cases_file=Path(__file__).with_name("cases.yaml"),
    order=70,
)
