import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import Link from "next/link";
import "./dashboard.css";

// Both faces are SIL Open Font License files kept in app/fonts, so builds work offline and
// the dashboard never contacts a font service.
const display = localFont({ src: "./fonts/MonaSans-latin.woff2", weight: "400 600", variable: "--font-mona", display: "swap" });
const mono = localFont({ src: "./fonts/GeistMono-latin.woff2", weight: "400 500", variable: "--font-geist-mono", display: "swap" });

export const metadata: Metadata = {
  title: { default: "Redteam Scanner: security scans for your LLM apps", template: "%s · Redteam Scanner" },
  description: "Start scans of chatbots you are authorized to test, follow them, and read which attacks worked.",
  icons: { icon: "/favicon.svg" },
  robots: { index: false },
};

export const viewport: Viewport = { themeColor: "#dfdedb" };

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="en"
      className={`${display.variable} ${mono.variable}`}
      data-type="software"
      data-radius="sharp"
      data-buttons="solid"
      data-motion=""
    >
      <head>
        {/* The design kit ships as plain CSS files; dashboard.css is imported after them. */}
        {/* eslint-disable-next-line @next/next/no-css-tags */}
        <link rel="stylesheet" href="/assets/system.css" precedence="kit" />
        {/* eslint-disable-next-line @next/next/no-css-tags */}
        <link rel="stylesheet" href="/assets/motion/motion.css" precedence="kit" />
      </head>
      <body>
        <header className="appbar">
          <div className="wrap appbar__row">
            <a className="skip-link" href="#top">
              Skip to content
            </a>
            <Link className="appbar__logo" href="/">
              <span className="appbar__mark" aria-hidden="true" />
              Redteam Scanner
            </Link>
            <nav aria-label="Main" className="appbar__links">
              <Link href="/">Scans</Link>
            </nav>
            <Link className="btn btn--primary" href="/new">
              New scan
            </Link>
          </div>
        </header>
        <main id="top" className="page">
          <div className="wrap">{children}</div>
        </main>
        <footer className="appfoot">
          <div className="wrap">
            <p className="t-small muted">
              For systems you own or have written permission to test. Passing these tests does not prove an
              application is secure.
            </p>
          </div>
        </footer>
      </body>
    </html>
  );
}
