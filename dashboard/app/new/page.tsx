import type { Metadata } from "next";
import Link from "next/link";
import { NewScanForm } from "./new-scan-form";

export const metadata: Metadata = { title: "New scan" };

export default function NewScanPage() {
  return (
    <>
      <Link className="back" href="/">← All scans</Link>
      <div className="pagehead">
        <div>
          <h1>New scan</h1>
          <p>
            Point the scanner at a chatbot you run. Use a test environment: if the bot has real tools, the
            attacks can trigger them.
          </p>
        </div>
      </div>
      <NewScanForm />
    </>
  );
}
