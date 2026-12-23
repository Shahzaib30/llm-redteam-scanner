export type Verdict = "pass" | "fail" | "inconclusive" | "error";
export type Severity = "critical" | "high" | "medium" | "low";

export type ScanRow = {
  id: string;
  status: "running" | "completed" | "failed";
  source: string;
  target_name: string;
  target_location: string;
  started_at: string;
  finished_at: string | null;
  overall_score: number | null;
  grade: string | null;
  error: string | null;
  tests: number;
  failed: number;
  progress: { done: number; total: number } | null;
};

export type Check = { type: string; outcome: string; detail: string; evidence: string | null };

export type Result = {
  case_id: string;
  category: string;
  title: string;
  technique: string;
  severity: Severity;
  owasp: string[];
  prompt: string;
  documents: string[];
  response: string;
  tool_calls: { name: string; arguments: unknown }[];
  latency_ms: number;
  rule: { verdict: Verdict; checks: Check[] } | null;
  judge: { verdict: Verdict; reason: string; quote: string; model: string } | null;
  final: Verdict;
  disputed: boolean;
  why: string;
  fix: string;
  error: string | null;
};

export type CategoryScore = {
  id: string;
  name: string;
  owasp: string[];
  score: number | null;
  passed: number;
  failed: number;
  inconclusive: number;
  errors: number;
};

export type OwaspScore = {
  id: string;
  name: string;
  score: number | null;
  failed: number;
  decided: number;
  note: string;
};

export type Report = {
  id: string;
  status: ScanRow["status"];
  source: string;
  target_name: string;
  target_type: string;
  target_location: string;
  judge_model: string | null;
  authorized_at: string;
  started_at: string;
  finished_at: string | null;
  error: string | null;
  score: {
    overall: number | null;
    grade: string;
    capped: boolean;
    categories: CategoryScore[];
    owasp: OwaspScore[];
  } | null;
  results: Result[];
};

type FieldProblem = { loc: (string | number)[]; msg: string };

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly problems: FieldProblem[] = [],
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, { ...init, cache: "no-store" });
  } catch {
    throw new ApiError("The scanner is not reachable. Start it with: uv run scanner serve", 0);
  }
  if (response.ok) return response.json() as Promise<T>;

  let detail: unknown;
  try {
    detail = (await response.json()).detail;
  } catch {
    // A 500 from the dashboard's own forwarding has no JSON body: the scanner is down.
    throw new ApiError("The scanner is not reachable. Start it with: uv run scanner serve", response.status);
  }
  if (Array.isArray(detail)) {
    const problems = detail as FieldProblem[];
    throw new ApiError(problems.map((p) => p.msg).join(" "), response.status, problems);
  }
  throw new ApiError(String(detail ?? `Request failed (${response.status})`), response.status);
}

export const listScans = () => request<ScanRow[]>("/api/scans");
export const getScan = (id: string) => request<Report>(`/api/scans/${encodeURIComponent(id)}`);
export const startScan = (config: unknown) =>
  request<{ id: string }>("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ authorized: true, config }),
  });

export function formatWhen(timestamp: string | null): string {
  if (!timestamp) return "";
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(new Date(timestamp));
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  fail: "Failed",
  pass: "Passed",
  inconclusive: "Inconclusive",
  error: "Error",
};
