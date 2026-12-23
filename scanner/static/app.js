const form = document.querySelector("#form");
const error = document.querySelector("#error");
const rows = document.querySelector("#scans");
const button = form.querySelector("button");

form.elements.type.addEventListener("change", (event) => {
  for (const set of form.querySelectorAll("fieldset")) {
    set.hidden = set.disabled = set.dataset.type !== event.target.value;
  }
});

const value = (name) => form.elements[name].value.trim();
const lines = (name) => value(name).split("\n").map((l) => l.trim()).filter(Boolean);

function json(name, label) {
  if (!value(name)) return {};
  try {
    return JSON.parse(value(name));
  } catch {
    throw new Error(label + " must be valid JSON.");
  }
}

function buildConfig() {
  const type = value("type");
  const target = { type, name: value("name"), headers: json("headers", "Request headers") };
  const names = type === "http"
    ? ["url", "prompt_path", "response_path", "documents_path", "tool_calls_path"]
    : ["base_url", "model", "api_key", "system_prompt"];
  for (const name of names) if (value(name)) target[name] = value(name);
  if (type === "http") target.body = json("body", "Extra request fields");

  const known = { system_prompt_markers: lines("markers"), secrets: lines("secrets") };
  if (target.system_prompt) known.system_prompt = target.system_prompt;
  const config = { target, known, limits: { requests_per_minute: Number(value("rpm")) } };

  if (value("judge_model")) {
    config.judge = { model: value("judge_model") };
    if (value("judge_url")) config.judge.base_url = value("judge_url");
    if (value("judge_key")) config.judge.api_key = value("judge_key");
  } else if (value("judge_url") || value("judge_key")) {
    throw new Error("Enter a judge model, or clear the judge fields.");
  }
  return config;
}

function describe(detail) {
  if (!Array.isArray(detail)) return String(detail);
  return detail.map((d) => d.loc.slice(2).join(".") + ": " + d.msg).join("\n");
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  error.textContent = "";
  button.disabled = true;
  try {
    const response = await fetch("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ authorized: form.elements.authorized.checked, config: buildConfig() }),
    });
    if (!response.ok) throw new Error(describe((await response.json()).detail));
    await refresh();
  } catch (problem) {
    error.textContent = problem.message;
  } finally {
    button.disabled = false;
  }
});

// Target names come from users and servers, so cells are only ever filled with textContent.
function cell(text, className) {
  const td = document.createElement("td");
  td.textContent = text;
  if (className) td.className = className;
  return td;
}

function row(scan) {
  const tr = document.createElement("tr");
  let status = scan.status;
  if (scan.progress) status += " " + scan.progress.done + "/" + scan.progress.total;
  if (scan.error) status += ": " + scan.error;
  const done = scan.status === "completed";
  const score = scan.overall_score === null ? "" : scan.overall_score + " (" + scan.grade + ")";
  const links = document.createElement("td");
  if (scan.status !== "running") {
    for (const [label, href] of [["HTML", "/scans/" + scan.id], ["JSON", "/api/scans/" + scan.id]]) {
      const a = document.createElement("a");
      a.href = href;
      a.textContent = label;
      links.append(a, " ");
    }
  }
  tr.append(
    cell(scan.target_name),
    cell(new Date(scan.started_at).toLocaleString()),
    cell(status),
    cell(score, "num"),
    cell(done ? scan.failed + " of " + scan.tests : "", "num"),
    links,
  );
  return tr;
}

async function refresh() {
  const scans = await (await fetch("/api/scans")).json();
  rows.replaceChildren(...scans.map(row));
  if (!scans.length) {
    const empty = cell("No scans yet.", "muted");
    empty.colSpan = 6;
    rows.append(document.createElement("tr"));
    rows.firstChild.append(empty);
  }
}

refresh();
setInterval(() => refresh().catch(() => {}), 2000);
