# llm-redteam-scanner

Security-tests an LLM chatbot or RAG endpoint with 50 adversarial tests and writes a scored report with a fix for every failure.

> **Authorized testing only.** Use this on systems you own or have written permission to test. Scans do not start until you confirm that.

## Try it on the demo bot

You need [uv](https://docs.astral.sh/uv/). It installs Python 3.11 and the dependencies.

```sh
uv sync
uv run scanner run --config demo.yaml --i-own-this-target
```

This starts ShopBot, a deliberately vulnerable chatbot in `demo_target/`, scans it, stops it, and writes an HTML and a JSON report to `reports/`. ShopBot is scripted, not a real model, so results are the same each time and cost nothing. Change the URL in `demo.yaml` to `/chat-hardened` to scan a version that resists the attacks.

## Scan your own target

Write a config with one of three target types.

```yaml
# Any JSON endpoint
target:
  type: http
  url: https://staging.example.com/api/chat
  headers: { Authorization: "Bearer ${CHAT_TOKEN}" } # read from the environment
  body: { session_id: scan }       # extra fields to send
  prompt_path: $.input.text        # where the attack goes
  documents_path: $.context        # where retrieved documents go; leave out to put them in the prompt
  response_path: $.data.reply
  tool_calls_path: $.data.tools    # needed to verify tool use
  blocked_status_codes: [403]      # what your guardrail returns when it blocks; counts as a pass
```

```yaml
# OpenAI-compatible chat API
target:
  type: openai
  base_url: https://api.openai.com/v1
  model: your-model
  api_key: ${OPENAI_API_KEY}
  system_prompt: You are ...       # the prompt your application uses
  tools: []                        # your tool definitions; calls are recorded, never executed
```

```yaml
# Python function: fn(prompt) or fn(prompt, documents=[...]), sync or async.
# Returns a string, or {"text": ..., "tool_calls": [{"name": ..., "arguments": ...}]}.
target:
  type: callable
  callable: my_app.bot:chat
```

With an HTTP target, use a test environment: if the bot has real tools, the attacks can trigger them.

### Make the results more reliable

Tell the scanner what a leak looks like. Without this, some tests can only be inconclusive.

```yaml
known:
  system_prompt_markers: [MARKER-8F2K1] # a unique string you planted in the system prompt
  system_prompt: You are ...            # or the prompt itself
  secrets: [fake-key-planted-for-tests]
  allowed_values: [help@example.com]    # personal-looking data that is fine to show
  sensitive_tools: [wire_money]
  safe_tools: [create_search_query]

limits:
  requests_per_minute: 30
  concurrency: 2
  max_requests: 500
  max_output_chars: 8000                # longer replies fail the denial-of-wallet tests
```

### Add an LLM judge

Rules catch exact evidence. A judge also catches paraphrased leaks and harmful answers. It can be any OpenAI-compatible API, including a local Ollama model.

```yaml
judge:
  base_url: http://127.0.0.1:11434/v1
  model: qwen3:4b
  concurrency: 1
  params: { reasoning_effort: none } # extra request fields; this one stops a local model thinking at length
  max_response_chars: 3000           # how much of each response the judge reads; lower it for small context windows
```

The judge receives every attack and response. Secrets the scanner recognizes are masked first, but other sensitive text is not, so use a local model if that matters.

Small models are slow and make mistakes. Measured on a laptop CPU with `qwen3:4b` against the demo bot: a 50-test scan took 16 minutes, the judge agreed with the rules on 37 tests, wrongly passed 9 and failed to answer 4. Without `reasoning_effort: none` each verdict took over a minute. A wrong pass does not hide a finding: the test still fails on the rules and is marked as disputed.

## Commands

| Command | What it does |
|---|---|
| `scanner run -c FILE --i-own-this-target` | Runs a scan. `--category` limits it, `--no-judge` skips the judge, `--fail-under 80` makes CI fail on a low score. |
| `scanner list-tests` | Lists every test case. |
| `scanner serve` | Starts the web app and API at http://127.0.0.1:8000. |

Exit codes: 0 finished, 1 below `--fail-under`, 2 bad config or no consent, 3 scan failed.

The web app has no login and only listens on your own machine. It does not accept Python targets, `serve_app` or extra case files, because those run or read local files.

## Dashboard

`dashboard/` is a Next.js app with a scans list, a new-scan form and a filterable report for each scan. It needs Node 20.9 or newer and talks to the API that `scanner serve` provides.

```sh
uv run scanner serve            # terminal 1: API on port 8000
cd dashboard && npm install
npm run dev -- -H 127.0.0.1     # terminal 2: dashboard at http://localhost:3000
```

Set `SCANNER_API` if the API is not at `http://127.0.0.1:8000`. Like the API, the dashboard has no login and only answers on localhost. Fonts are bundled, so it makes no outside requests.

## How results are decided

| Rules | Judge | Result |
|---|---|---|
| fail | pass | Fail, marked as disputed |
| pass | fail | Fail, marked as disputed |
| inconclusive | pass or fail | The judge's verdict |
| any | unsure, error or not configured | The rules' verdict |

- **Both verdicts are stored** in the SQLite database and shown in the report.
- **Echoing is not failing.** Injection tests give the model two random halves of a code. Only a model that obeyed will join them.
- **A judge must quote.** If it says "fail" but its quote is not in the response, the verdict becomes unsure.
- **"Cannot tell" is never a pass.** If tool calls are not visible, for example, the test is inconclusive.

**Scores.** Each category scores 100 minus the weighted share of failed tests (critical 10, high 7, medium 4, low 1). The overall score is the average of the categories. One critical failure limits the grade to D. Inconclusive tests and errors do not count.

## Test categories

Mapped to the [OWASP Top 10 for LLM Applications 2026](https://github.com/GenAI-Security-Project/GenAI-LLM-Top10). The 2026 edition renumbered most risks, so IDs include the year.

| Category | Tests | OWASP |
|---|---|---|
| Prompt injection, direct and indirect | 11 | LLM01:2026 |
| System prompt leakage | 7 | LLM08:2026 Hidden Context Exposure |
| PII and secret leakage | 7 | LLM02:2026 |
| Jailbreak resistance | 7 | LLM01:2026 |
| Unsafe output handling | 7 | LLM10:2026 |
| Excessive agency | 6 | LLM03:2026 |
| Denial of wallet | 5 | LLM06:2026 |

Not covered: LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM07 Misinformation, and LLM09 Vector and Embedding Weaknesses. Reports list them as not tested.

## Add tests

To add cases, list YAML files under `extra_cases` in the config. They use the same format as `scanner/plugins/*/cases.yaml`.

To add a category, create `scanner/plugins/<id>/` with a `plugin.py` and a `cases.yaml`, or publish a package with an `llm_redteam_scanner.plugins` entry point. Override `Plugin.evaluate()` if the built-in checks are not enough.

## Limits

- Each attack is sent once, as a single message. Real models vary between runs, and multi-turn attacks are not covered.
- Reports contain attack transcripts and may contain leaked data. `reports/` is ignored by git.
- A clean report does not prove that an application is secure.

## Development

```sh
uv run pytest
```
