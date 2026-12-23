"use client";

import Link from "next/link";
import { formatWhen, listScans, type ScanRow } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";

function Status({ scan }: { scan: ScanRow }) {
  if (scan.status === "running") {
    const progress = scan.progress ? ` ${scan.progress.done} of ${scan.progress.total}` : "";
    return <span className="v v--running">Running{progress}</span>;
  }
  if (scan.status === "failed") return <span className="v v--fail">Did not finish</span>;
  return <span className="v v--pass">Finished</span>;
}

export function ScanList() {
  const { data, error } = usePoll(listScans, () => true, "scans");

  if (error && !data) return <p className="notice" role="alert">{error}</p>;
  if (!data) return <p className="empty" role="status">Loading scans</p>;
  if (data.length === 0) {
    return (
      <p className="empty">
        No scans yet. <Link className="link" href="/new">Start a scan</Link>
      </p>
    );
  }

  return (
    <>
      {error && <p className="notice" role="alert">{error}</p>}
      <div className="tablewrap">
        <table className="table">
          <thead>
            <tr>
              <th scope="col">Target</th>
              <th scope="col">Started</th>
              <th scope="col">Status</th>
              <th scope="col" className="num">Score</th>
              <th scope="col" className="num">Failed</th>
            </tr>
          </thead>
          <tbody>
            {data.map((scan) => (
              <tr key={scan.id}>
                <td>
                  <Link href={`/scan?id=${encodeURIComponent(scan.id)}`}>{scan.target_name}</Link>
                  <small>{scan.target_location}</small>
                </td>
                <td>{formatWhen(scan.started_at)}</td>
                <td>
                  <Status scan={scan} />
                  {scan.error && <small>{scan.error}</small>}
                </td>
                <td className="num">
                  {scan.overall_score === null ? "" : `${scan.overall_score} (${scan.grade})`}
                </td>
                <td className="num">{scan.status === "completed" ? `${scan.failed} of ${scan.tests}` : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
