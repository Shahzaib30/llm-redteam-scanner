import type { Metadata } from "next";
import { Suspense } from "react";
import { ScanReport } from "./scan-report";

export const metadata: Metadata = { title: "Scan report" };

export default function ScanPage() {
  // The scan id is in the query string, which is only known in the browser.
  return (
    <Suspense fallback={<p className="empty" role="status">Loading scan</p>}>
      <ScanReport />
    </Suspense>
  );
}
