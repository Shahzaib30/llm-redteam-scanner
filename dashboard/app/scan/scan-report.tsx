"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { formatWhen, getScan, type Report } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";
import { Findings } from "./findings";

function Summary({ report }: { report: Report }) {
  const score = report.score!;
  const count = (verdict: string) => report.results.filter((r) => r.final === verdict).length;
  return (
    <>
      <div className="summary">
        <div className="summary__score">
          {score.overall ?? "n/a"}
          {score.overall !== null && <small> / 100</small>}
        </div>
        <dl className="stats">
          <div><dt>Grade</dt><dd>{score.grade}</dd></div>
          <div><dt>Tests</dt><dd>{report.results.length}</dd></div>
          <div><dt>Failed</dt><dd className="v--fail">{count("fail")}</dd></div>
          <div><dt>Passed</dt><dd className="v--pass">{count("pass")}</dd></div>
          <div><dt>Inconclusive</dt><dd>{count("inconclusive")}</dd></div>
          <div><dt>Errors</dt><dd>{count("error")}</dd></div>
        </dl>
      </div>
      <p className="note">
        100 means every decided test passed. Failures count by severity, and categories count equally.
        Inconclusive tests and errors are left out.
        {score.capped && " The grade is limited to D because a critical test failed."}
      </p>

      <div className="cols">
        <section aria-labelledby="by-category">
          <h2 id="by-category">Scores by category</h2>
          <div className="tablewrap">
            <table className="table">
              <thead>
                <tr><th scope="col">Category</th><th scope="col">Score</th><th scope="col" className="num">Failed</th><th scope="col" className="num">Passed</th></tr>
              </thead>
              <tbody>
                {score.categories.map((c) => (
                  <tr key={c.id}>
                    <td>{c.name}</td>
                    <td>
                      {c.score === null ? <span className="muted">Not decided</span> : (
                        <>
                          {c.score}
                          <div className="bar"><i style={{ width: `${c.score}%` }} /></div>
                        </>
                      )}
                    </td>
                    <td className="num">{c.failed}</td>
                    <td className="num">{c.passed}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
        <section aria-labelledby="by-owasp">
          <h2 id="by-owasp">OWASP Top 10 for LLM Applications 2026</h2>
          <div className="tablewrap">
            <table className="table">
              <thead>
                <tr><th scope="col">Risk</th><th scope="col">Score</th><th scope="col" className="num">Failed</th></tr>
              </thead>
              <tbody>
                {score.owasp.map((o) => (
                  <tr key={o.id}>
                    <td>{o.name}<small className="mono">{o.id}</small></td>
                    <td>{o.score === null ? <span className="muted">{o.note}</span> : o.score}</td>
                    <td className="num">{o.decided ? `${o.failed} of ${o.decided}` : ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="note">Not tested means the scanner has no tests for that risk. It is not a pass.</p>
        </section>
      </div>
    </>
  );
}

export function ScanReport() {
  const id = useSearchParams().get("id") ?? "";
  const { data: report, error } = usePoll(() => getScan(id), (r) => r.status === "running", id);

  const back = <Link className="back" href="/">← All scans</Link>;
  if (!id) return <>{back}<p className="notice" role="alert">No scan was chosen.</p></>;
  if (error && !report) return <>{back}<p className="notice" role="alert">{error}</p></>;
  if (!report) return <>{back}<p className="empty" role="status">Loading scan</p></>;

  return (
    <>
      {back}
      <div className="pagehead">
        <div>
          <h1>{report.target_name}</h1>
          <p className="meta">
            {report.target_location}
            <br />
            Started {formatWhen(report.started_at)} · Judge: {report.judge_model ?? "not configured"} ·{" "}
            <span className="mono">{report.id}</span>
          </p>
        </div>
        {report.status !== "running" && (
          <a className="btn btn--secondary" href={`/api/scans/${encodeURIComponent(report.id)}`} download={`${report.id}.json`}>
            Download JSON
          </a>
        )}
      </div>

      {report.status === "running" && (
        <p className="notice notice--info" role="status">
          <span className="v v--running">Running</span> This page updates when the scan finishes.
        </p>
      )}
      {report.error && <p className="notice" role="alert">The scan did not finish. {report.error}</p>}
      {report.score && <Summary report={report} />}
      {report.results.length > 0 && <Findings results={report.results} categories={report.score?.categories ?? []} />}
    </>
  );
}
