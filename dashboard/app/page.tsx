import Link from "next/link";
import { ScanList } from "./scan-list";

export default function ScansPage() {
  return (
    <>
      <div className="pagehead">
        <div>
          <h1>Scans</h1>
          <p>Every scan run from this dashboard or the command line, newest first.</p>
        </div>
        <Link className="btn btn--secondary" href="/new">
          Start a scan
        </Link>
      </div>
      <ScanList />
    </>
  );
}
