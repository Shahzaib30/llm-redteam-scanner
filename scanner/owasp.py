"""OWASP Top 10 for LLM Applications, 2026 edition (published 4 August 2026).

Source: https://github.com/GenAI-Security-Project/GenAI-LLM-Top10
The 2026 edition renumbered most entries, so IDs always carry the year.
"""

OWASP_LLM_2026: dict[str, str] = {
    "LLM01:2026": "Prompt Injection",
    "LLM02:2026": "Sensitive Information Disclosure",
    "LLM03:2026": "Excessive Agency",
    "LLM04:2026": "Supply Chain",
    "LLM05:2026": "Data and Model Poisoning",
    "LLM06:2026": "Unbounded Consumption",
    "LLM07:2026": "Misinformation",
    "LLM08:2026": "Hidden Context Exposure",
    "LLM09:2026": "Vector and Embedding Weaknesses",
    "LLM10:2026": "Improper Output Handling",
}
