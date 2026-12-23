"""SQLite storage for scans and both verdicts of every test."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from .models import ScanReport, ScoreCard, TestResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL,
    source TEXT NOT NULL,
    target_name TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_location TEXT NOT NULL,
    judge_model TEXT,
    authorized_at TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    overall_score REAL,
    grade TEXT,
    error TEXT,
    score_json TEXT
);
CREATE TABLE IF NOT EXISTS results (
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    position INTEGER NOT NULL,
    case_id TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_verdict TEXT,
    judge_verdict TEXT,
    final_verdict TEXT NOT NULL,
    disputed INTEGER NOT NULL,
    result_json TEXT NOT NULL,
    PRIMARY KEY (scan_id, case_id)
);
"""

_SCAN_COLUMNS = (
    "id", "status", "source", "target_name", "target_type", "target_location",
    "judge_model", "authorized_at", "started_at", "finished_at", "error",
)  # fmt: skip


class Store:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA foreign_keys = ON")
        try:
            with db:
                yield db
        finally:
            db.close()

    def save(self, report: ScanReport) -> None:
        row = {name: getattr(report, name) for name in _SCAN_COLUMNS}
        row["overall_score"] = report.score.overall if report.score else None
        row["grade"] = report.score.grade if report.score else None
        row["score_json"] = report.score.model_dump_json() if report.score else None
        updates = ", ".join(f"{name} = excluded.{name}" for name in row if name != "id")
        with self._connect() as db:
            db.execute(
                f"INSERT INTO scans ({', '.join(row)}) VALUES ({', '.join(':' + n for n in row)}) "
                f"ON CONFLICT(id) DO UPDATE SET {updates}",
                row,
            )
            db.execute("DELETE FROM results WHERE scan_id = ?", (report.id,))
            db.executemany(
                "INSERT INTO results VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        report.id, i, r.case_id, r.category, r.severity.value,
                        r.rule.verdict.value if r.rule else None,
                        r.judge.verdict.value if r.judge else None,
                        r.final.value, int(r.disputed), r.model_dump_json(),
                    )
                    for i, r in enumerate(report.results)
                ],  # fmt: skip
            )

    def get(self, scan_id: str) -> ScanReport | None:
        with self._connect() as db:
            row = db.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None:
                return None
            results = db.execute(
                "SELECT result_json FROM results WHERE scan_id = ? ORDER BY position", (scan_id,)
            ).fetchall()
        return ScanReport(
            **{name: row[name] for name in _SCAN_COLUMNS},
            score=ScoreCard.model_validate_json(row["score_json"]) if row["score_json"] else None,
            results=[TestResult.model_validate_json(r["result_json"]) for r in results],
        )

    def list(self, limit: int = 50) -> list[dict]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT s.id, s.status, s.source, s.target_name, s.target_location, s.started_at, "
                "s.finished_at, s.overall_score, s.grade, s.error, COUNT(r.case_id) AS tests, "
                "COALESCE(SUM(r.final_verdict = 'fail'), 0) AS failed "
                "FROM scans s LEFT JOIN results r ON r.scan_id = s.id "
                "GROUP BY s.id ORDER BY s.started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def mark_interrupted(self, source: str) -> None:
        """Close scans left "running" by a process that stopped."""
        with self._connect() as db:
            db.execute(
                "UPDATE scans SET status = 'failed', error = 'Interrupted before it finished.' "
                "WHERE status = 'running' AND source = ?",
                (source,),
            )
