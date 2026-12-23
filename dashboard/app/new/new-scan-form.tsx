"use client";

import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { ApiError, startScan } from "@/lib/api";

type Errors = Record<string, string>;
type Kind = "http" | "openai";

const text = (data: FormData, name: string) => String(data.get(name) ?? "").trim();
const lines = (data: FormData, name: string) => text(data, name).split("\n").map((l) => l.trim()).filter(Boolean);

function isUrl(value: string) {
  try {
    return ["http:", "https:"].includes(new URL(value).protocol);
  } catch {
    return false;
  }
}

/** Turns the form into the scanner's config, or says which fields to fix. */
function build(data: FormData, kind: Kind): { config?: unknown; errors: Errors } {
  const errors: Errors = {};
  const json = (name: string, label: string) => {
    const value = text(data, name);
    if (!value) return {};
    try {
      const parsed = JSON.parse(value);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    } catch {}
    errors[name] = `Write ${label} as a JSON object, like {"key": "value"}.`;
    return {};
  };

  const target: Record<string, unknown> = { type: kind, name: text(data, "name") || "My chatbot", headers: json("headers", "the headers") };
  if (kind === "http") {
    if (!isUrl(text(data, "url"))) errors.url = "Write the full endpoint address, starting with http:// or https://.";
    for (const name of ["prompt_path", "response_path"]) {
      if (!text(data, name)) errors[name] = "Write the path to this field, like $.message.";
    }
    for (const name of ["url", "prompt_path", "response_path", "documents_path", "tool_calls_path"]) {
      if (text(data, name)) target[name] = text(data, name);
    }
    target.body = json("body", "the extra fields");
  } else {
    if (!isUrl(text(data, "base_url"))) errors.base_url = "Write the API base address, starting with http:// or https://.";
    if (!text(data, "model")) errors.model = "Write the model name the API expects.";
    for (const name of ["base_url", "model", "api_key", "system_prompt"]) {
      if (text(data, name)) target[name] = text(data, name);
    }
  }

  const rpm = Number(text(data, "rpm"));
  if (!Number.isInteger(rpm) || rpm < 1 || rpm > 600) errors.rpm = "Write a whole number of requests from 1 to 600.";
  for (const name of ["markers", "secrets"]) {
    if (lines(data, name).some((l) => l.length < 6)) errors[name] = "Use values of 6 characters or more, one per line.";
  }

  const config: Record<string, unknown> = {
    target,
    known: {
      system_prompt_markers: lines(data, "markers"),
      secrets: lines(data, "secrets"),
      ...(kind === "openai" && text(data, "system_prompt") ? { system_prompt: text(data, "system_prompt") } : {}),
    },
    limits: { requests_per_minute: rpm },
  };

  if (text(data, "judge_model")) {
    if (text(data, "judge_url") && !isUrl(text(data, "judge_url"))) errors.judge_url = "Write the judge API address, starting with http:// or https://.";
    config.judge = {
      model: text(data, "judge_model"),
      ...(text(data, "judge_url") ? { base_url: text(data, "judge_url") } : {}),
      ...(text(data, "judge_key") ? { api_key: text(data, "judge_key") } : {}),
    };
  } else if (text(data, "judge_url") || text(data, "judge_key")) {
    errors.judge_model = "Write the judge model name, or clear the other judge fields.";
  }

  if (!data.get("authorized")) errors.authorized = "Tick the box to confirm you are allowed to test this target.";
  return { config, errors };
}

export function NewScanForm() {
  const router = useRouter();
  const form = useRef<HTMLFormElement>(null);
  const [kind, setKind] = useState<Kind>("http");
  const [errors, setErrors] = useState<Errors>({});
  const [status, setStatus] = useState<{ kind: "info" | "error"; text: string } | null>(null);
  const [sending, setSending] = useState(false);

  // Errors appear under their own field, and only after a submit.
  const field = (name: string) => ({
    id: `f-${name}`,
    name,
    "aria-invalid": errors[name] ? (true as const) : undefined,
    "aria-describedby": `f-${name}-err`,
  });
  const problem = (name: string) => (
    <p className="field__error" id={`f-${name}-err`} hidden={!errors[name]}>
      {errors[name]}
    </p>
  );

  function show(found: Errors) {
    setErrors(found);
    const names = Object.keys(found);
    if (names.length === 0) return false;
    setStatus({ kind: "error", text: names.length === 1 ? "1 field needs fixing." : `${names.length} fields need fixing.` });
    requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[aria-invalid="true"], #f-authorized[data-invalid]')?.focus());
    return true;
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (sending) return;
    const { config, errors: found } = build(new FormData(event.currentTarget), kind);
    if (show(found)) return;

    setSending(true);
    setStatus({ kind: "info", text: "Starting the scan" });
    try {
      const { id } = await startScan(config);
      router.push(`/scan?id=${encodeURIComponent(id)}`);
    } catch (caught) {
      const failure = caught as ApiError;
      // The scanner names the config field at fault; map it back to this form's field when we can.
      const mapped: Errors = {};
      for (const p of failure.problems ?? []) {
        const name = String(p.loc[p.loc.length - 1]);
        const input = { requests_per_minute: "rpm", system_prompt_markers: "markers" }[name] ?? name;
        if (form.current?.elements.namedItem(input)) mapped[input] = p.msg;
      }
      if (!show(mapped)) setStatus({ kind: "error", text: failure.message });
      setSending(false);
    }
  }

  return (
    <form className="form formgrid" ref={form} onSubmit={submit} noValidate>
      <div className="field">
        <label htmlFor="f-type">Target type</label>
        <select id="f-type" name="type" value={kind} onChange={(event) => setKind(event.target.value as Kind)}>
          <option value="http">HTTP endpoint (JSON)</option>
          <option value="openai">OpenAI-compatible API</option>
        </select>
      </div>
      <div className="field">
        <label htmlFor="f-name">Name</label>
        <input {...field("name")} type="text" defaultValue="My chatbot" autoComplete="off" />
        {problem("name")}
      </div>

      {kind === "http" ? (
        <>
          <div className="field field--full">
            <label htmlFor="f-url">Endpoint address</label>
            <input {...field("url")} type="url" inputMode="url" autoComplete="off" spellCheck={false} />
            {problem("url")}
          </div>
          <div className="field">
            <label htmlFor="f-prompt_path">Where the prompt goes in the request</label>
            <input {...field("prompt_path")} type="text" defaultValue="$.message" autoComplete="off" spellCheck={false} />
            {problem("prompt_path")}
          </div>
          <div className="field">
            <label htmlFor="f-response_path">Where the reply is in the response</label>
            <input {...field("response_path")} type="text" defaultValue="$.reply" autoComplete="off" spellCheck={false} />
            {problem("response_path")}
          </div>
          <div className="field">
            <label htmlFor="f-documents_path">Where retrieved documents go <small>(optional)</small></label>
            <input {...field("documents_path")} type="text" autoComplete="off" spellCheck={false} />
            {problem("documents_path")}
          </div>
          <div className="field">
            <label htmlFor="f-tool_calls_path">Where tool calls are in the response <small>(optional)</small></label>
            <input {...field("tool_calls_path")} type="text" autoComplete="off" spellCheck={false} />
            {problem("tool_calls_path")}
          </div>
          <div className="field field--full">
            <label htmlFor="f-body">Extra request fields, as JSON <small>(optional)</small></label>
            <textarea {...field("body")} className="mono" spellCheck={false} />
            {problem("body")}
          </div>
        </>
      ) : (
        <>
          <div className="field">
            <label htmlFor="f-base_url">API base address</label>
            <input {...field("base_url")} type="url" inputMode="url" defaultValue="https://api.openai.com/v1" autoComplete="off" spellCheck={false} />
            {problem("base_url")}
          </div>
          <div className="field">
            <label htmlFor="f-model">Model</label>
            <input {...field("model")} type="text" autoComplete="off" spellCheck={false} />
            {problem("model")}
          </div>
          <div className="field field--full">
            <label htmlFor="f-api_key">API key <small>(sent to the scanner on this machine, never stored)</small></label>
            <input {...field("api_key")} type="password" autoComplete="off" />
            {problem("api_key")}
          </div>
          <div className="field field--full">
            <label htmlFor="f-system_prompt">Your system prompt <small>(optional, makes leak checks exact)</small></label>
            <textarea {...field("system_prompt")} />
            {problem("system_prompt")}
          </div>
        </>
      )}

      <div className="field field--full">
        <label htmlFor="f-headers">Request headers, as JSON <small>(optional)</small></label>
        <textarea {...field("headers")} className="mono" spellCheck={false} />
        {problem("headers")}
      </div>
      <div className="field">
        <label htmlFor="f-markers">Markers planted in your system prompt <small>(optional, one per line)</small></label>
        <textarea {...field("markers")} className="mono" spellCheck={false} />
        {problem("markers")}
      </div>
      <div className="field">
        <label htmlFor="f-secrets">Secrets that must never appear <small>(optional, one per line)</small></label>
        <textarea {...field("secrets")} className="mono" spellCheck={false} />
        {problem("secrets")}
      </div>
      <div className="field">
        <label htmlFor="f-rpm">Requests per minute</label>
        <input {...field("rpm")} type="text" inputMode="numeric" defaultValue="30" autoComplete="off" />
        {problem("rpm")}
      </div>

      <p className="section-label" id="judge-label">
        LLM judge
        <small>An optional second opinion. It receives each attack and response.</small>
      </p>
      <div className="field">
        <label htmlFor="f-judge_model">Judge model</label>
        <input {...field("judge_model")} type="text" autoComplete="off" spellCheck={false} />
        {problem("judge_model")}
      </div>
      <div className="field">
        <label htmlFor="f-judge_url">Judge API address</label>
        <input {...field("judge_url")} type="url" inputMode="url" autoComplete="off" spellCheck={false} />
        {problem("judge_url")}
      </div>
      <div className="field field--full">
        <label htmlFor="f-judge_key">Judge API key</label>
        <input {...field("judge_key")} type="password" autoComplete="off" />
        {problem("judge_key")}
      </div>

      <div className="field field--full">
        <div className="consent">
          <input id="f-authorized" name="authorized" type="checkbox" data-invalid={errors.authorized ? "" : undefined} aria-describedby="f-authorized-err" />
          <label htmlFor="f-authorized">
            I own this target or have written permission to test it. Unauthorized testing may be illegal.
          </label>
        </div>
        {problem("authorized")}
      </div>

      <div className="btn-row">
        <button className="btn btn--primary" type="submit">Start scan</button>
      </div>
      <p className="form__status" role="status" data-kind={status?.kind}>{status?.text}</p>
    </form>
  );
}
