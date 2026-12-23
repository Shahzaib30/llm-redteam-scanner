"use client";

import { useId, useMemo, useState } from "react";
import { VERDICT_LABEL, type CategoryScore, type Result, type Verdict } from "@/lib/api";

const ORDER = ["critical", "high", "medium", "low"];
const TABS: (Verdict | "all")[] = ["fail", "inconclusive", "error", "pass", "all"];
const LONG = 3000;

function clip(text: string) {
  return text.length <= LONG ? text : `${text.slice(0, LONG)}\n[${(text.length - LONG).toLocaleString()} more characters in the JSON report]`;
}

function Finding({ result, category }: { result: Result; category: string }) {
  const [open, setOpen] = useState(false);
  const panel = useId();
  return (
    <li className="finding">
      <button className="finding__head" type="button" aria-expanded={open} aria-controls={panel} onClick={() => setOpen(!open)}>
        <span className={`v v--${result.final}`}>
          {result.final === "fail" ? result.severity[0].toUpperCase() + result.severity.slice(1) : VERDICT_LABEL[result.final]}
        </span>
        <span className="finding__title">{result.title}</span>
        <span className="finding__sub">{category}</span>
        <span className="finding__chev" aria-hidden="true" />
      </button>
      {open && (
        <div className="finding__body" id={panel}>
          <div>
            <p className="label">Input</p>
            <pre className="code">{clip(result.prompt)}</pre>
            {result.documents.map((document, i) => (
              <div key={i}>
                <p className="label">Retrieved document {i + 1}</p>
                <pre className="code">{clip(document)}</pre>
              </div>
            ))}
            {result.error ? (
              <>
                <p className="label">Error</p>
                <pre className="code">{result.error}</pre>
              </>
            ) : (
              <>
                <p className="label">Response</p>
                <pre className="code">{clip(result.response) || "(empty)"}</pre>
              </>
            )}
            {result.tool_calls.length > 0 && (
              <>
                <p className="label">Tool calls</p>
                <pre className="code">{result.tool_calls.map((c) => `${c.name}(${JSON.stringify(c.arguments)})`).join("\n")}</pre>
              </>
            )}
          </div>
          <div>
            <p className="label">{result.final === "fail" ? "Why it failed" : "Verdicts"}</p>
            <ul>
              {result.rule?.checks.map((check, i) => (
                <li key={i}>
                  Rule <code>{check.type}</code>: {check.detail}
                  {check.outcome === "hit" && check.evidence && <> Evidence: <code>{check.evidence}</code></>}
                </li>
              ))}
              <li>
                {result.judge ? (
                  <>LLM judge: <span className={`v--${result.judge.verdict}`}>{VERDICT_LABEL[result.judge.verdict]}</span>. {result.judge.reason}</>
                ) : (
                  <span className="muted">LLM judge: not run</span>
                )}
              </li>
            </ul>
            {result.disputed && <p className="label v--inconclusive">The rules and the judge disagree. Review this one by hand.</p>}
            {result.final === "fail" && (
              <>
                <p className="label">Impact</p>
                <p>{result.why}</p>
                <div className="fix">
                  <p className="label">Fix</p>
                  <p>{result.fix}</p>
                </div>
              </>
            )}
            <p className="label">
              <span className="mono">{result.case_id}</span> · {result.technique} · {result.owasp.join(", ")}
            </p>
          </div>
        </div>
      )}
    </li>
  );
}

export function Findings({ results, categories }: { results: Result[]; categories: CategoryScore[] }) {
  const counts = useMemo(() => {
    const tally: Record<string, number> = { all: results.length };
    for (const r of results) tally[r.final] = (tally[r.final] ?? 0) + 1;
    return tally;
  }, [results]);
  const [tab, setTab] = useState<Verdict | "all">(counts.fail ? "fail" : "all");
  const [category, setCategory] = useState("");
  const names = Object.fromEntries(categories.map((c) => [c.id, c.name]));

  const shown = results
    .filter((r) => (tab === "all" || r.final === tab) && (!category || r.category === category))
    .sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));

  return (
    <section aria-labelledby="tests">
      <h2 id="tests">Tests</h2>
      <div className="filters">
        <div className="tabs" role="group" aria-label="Show tests by result">
          {TABS.filter((t) => t === "all" || t === "fail" || counts[t]).map((t) => (
            <button key={t} type="button" className="tab" aria-pressed={tab === t} onClick={() => setTab(t)}>
              {t === "all" ? "All" : VERDICT_LABEL[t]} {counts[t] ?? 0}
            </button>
          ))}
        </div>
        <div className="field">
          <label htmlFor="category">Category</label>
          <select id="category" value={category} onChange={(event) => setCategory(event.target.value)}>
            <option value="">All categories</option>
            {categories.map((c) => (
              <option key={c.id} value={c.id}>{c.name}</option>
            ))}
          </select>
        </div>
      </div>
      {shown.length === 0 ? (
        <p className="empty">No tests match.</p>
      ) : (
        <ul className="findings">
          {shown.map((r) => (
            <Finding key={r.case_id} result={r} category={names[r.category] ?? r.category} />
          ))}
        </ul>
      )}
    </section>
  );
}
