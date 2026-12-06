import type { InvDetail, InvSummary, Sample, Status, TraceResponse } from "./types";

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const r = await fetch(`/api${path}`, { headers: { "Content-Type": "application/json" }, ...init });
  if (!r.ok) {
    let msg = `${r.status} ${r.statusText}`;
    try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch { /* keep default */ }
    throw new Error(msg);
  }
  return r.json();
}

export const api = {
  health: () => req<any>("/health"),
  stats: () => req<any>("/dashboard/stats"),
  metrics: () => req<any>("/dashboard/metrics"),
  samples: () => req<{ samples: Sample[] }>("/alerts/samples"),
  status: () => req<Status>("/status"),
  verifyStatus: () => req<Status>("/status/verify", { method: "POST" }),
  analyze: (alert: unknown, mode: "auto" | "deterministic" = "auto") =>
    req<{ investigation_id: string; mode: string; requested_mode: string; fallback_reason: string | null; message: string }>(`/alerts/analyze?mode=${mode}`, { method: "POST", body: JSON.stringify(alert) }),
  list: (qs: string) => req<{ total: number; items: InvSummary[] }>(`/investigations?${qs}`),
  get: (id: string) => req<InvDetail>(`/investigations/${id}`),
  traces: (id: string) => req<TraceResponse>(`/investigations/${id}/traces`),
  evaluate: (body: unknown) => req<any>("/evaluate", { method: "POST", body: JSON.stringify(body) }),
  evalLatest: (dataset = "primary") => req<any>(`/evaluate/latest?dataset=${dataset}`),
};
