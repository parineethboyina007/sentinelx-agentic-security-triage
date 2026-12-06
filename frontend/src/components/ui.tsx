import { ReactNode, useEffect, useRef, useState } from "react";
import type { Verdict } from "../types";

const VERDICT: Record<string, string> = {
  malicious: "bg-red-500/15 text-red-300 border-red-500/30", suspicious: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  benign: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30", insufficient_evidence: "bg-slate-500/20 text-slate-300 border-slate-500/30",
};
const SEV: Record<string, string> = {
  Critical: "bg-red-500/15 text-red-300 border-red-500/30", High: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/30", Low: "bg-sky-500/15 text-sky-300 border-sky-500/30", Informational: "bg-slate-500/20 text-slate-300 border-slate-500/30",
};
export const SEV_COLORS: Record<string, string> = { Critical: "#f87171", High: "#fb923c", Medium: "#fbbf24", Low: "#38bdf8", Informational: "#64748b" };

export const Badge = ({ cls, children }: { cls: string; children: ReactNode }) => (
  <span className={`inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium ${cls}`}>{children}</span>
);
export const VerdictBadge = ({ v }: { v: Verdict | string | null }) => v ? <Badge cls={VERDICT[v] ?? ""}>{v.replace("_", " ")}</Badge> : <Badge cls={VERDICT.insufficient_evidence}>pending</Badge>;
export const SeverityBadge = ({ s }: { s: string | null }) => s ? <Badge cls={SEV[s] ?? ""}>{s}</Badge> : null;
const MODES: Record<string, { label: string; cls: string; tip: string }> = {
  agentic_llm: { label: "Claude-assisted", cls: "bg-violet-500/15 text-violet-300 border-violet-500/30", tip: "Claude selected the investigation tools via native tool use. Score, severity and verdict are still deterministic." },
  deterministic_demo: { label: "Deterministic demo · no LLM", cls: "bg-slate-500/20 text-slate-300 border-slate-500/30", tip: "Fixed rule-based playbook. Claude was not used (not configured)." },
  deterministic_baseline: { label: "Deterministic baseline · no LLM", cls: "bg-slate-500/20 text-slate-300 border-slate-500/30", tip: "Fixed rule-based playbook chosen explicitly. Claude was not used." },
  deterministic_fallback: { label: "Fallback · deterministic · no LLM", cls: "bg-amber-500/15 text-amber-300 border-amber-500/30", tip: "Claude was requested but unavailable; the deterministic playbook ran instead. Claude was not used." },
};
export const ModeBadge = ({ mode }: { mode: string | null }) => {
  if (!mode) return null;
  const m = MODES[mode] ?? { label: mode, cls: "bg-slate-500/20 text-slate-300 border-slate-500/30", tip: "" };
  return <span title={m.tip}><Badge cls={m.cls}>{m.label}</Badge></span>;
};
export const OriginBadge = ({ by }: { by: string }) => {
  const m: Record<string, [string, string]> = {
    claude: ["Claude chose", "bg-violet-500/15 text-violet-300 border-violet-500/30"], deterministic_playbook: ["Playbook ran", "bg-slate-500/20 text-slate-300 border-slate-500/30"],
    guardrail: ["Guardrail", "bg-amber-500/15 text-amber-300 border-amber-500/30"], orchestrator: ["Orchestrator", "bg-accent/15 text-accent border-accent/30"],
  };
  const [label, cls] = m[by] ?? [by, ""];
  return <Badge cls={cls}>{label}</Badge>;
};
export const SyntheticBadge = ({ children = "synthetic" }: { children?: ReactNode }) => <Badge cls="bg-sky-500/10 text-sky-300 border-sky-500/30">{children}</Badge>;
export const SourceBadge = ({ source, verified, label }: { source: string; verified: boolean; label?: string }) => {
  const fallback = ({ deterministic_rule: "deterministic rule", local_synthetic_intel: "local synthetic intelligence", mock_provider: "mock provider (synthetic)", external_provider: "external provider" } as Record<string, string>)[source] ?? source;
  const text = label ?? fallback;
  const synthetic = source === "local_synthetic_intel" || source === "mock_provider";
  return <span className="inline-flex gap-1">
    <Badge cls={synthetic ? "bg-sky-500/10 text-sky-300 border-sky-500/30" : "bg-ink-700 text-slate-300 border-ink-600"}>{text.replace(" · unavailable/unverified", "")}</Badge>
    {!verified && <Badge cls="bg-amber-500/10 text-amber-300 border-amber-500/30">unavailable/unverified</Badge>}
  </span>;
};

export const Card = ({ title, children, right, className = "" }: { title?: ReactNode; children: ReactNode; right?: ReactNode; className?: string }) => (
  <section className={`card ${className}`}>
    {title && <header className="flex items-center justify-between border-b border-ink-700 px-4 py-2.5"><h3 className="text-sm font-semibold text-slate-100">{title}</h3>{right}</header>}
    <div className="p-4">{children}</div>
  </section>
);
export const Stat = ({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) => (
  <div className="card px-4 py-3"><div className="label">{label}</div><div className="mt-1 text-2xl font-semibold text-slate-50">{value}</div>{sub && <div className="mt-0.5 text-xs text-slate-400">{sub}</div>}</div>
);
export const Empty = ({ children }: { children: ReactNode }) => <div className="rounded-md border border-dashed border-ink-600 p-6 text-center text-sm text-slate-400">{children}</div>;
export const ErrorBox = ({ error }: { error: string | null }) => error ? <div className="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">{error}</div> : null;

export function useAsync<T>(fn: () => Promise<T>, deps: unknown[] = [], pollMs?: number, stop?: (d: T) => boolean) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn); fnRef.current = fn;
  useEffect(() => {
    let alive = true; let timer: number | undefined;
    const run = async () => {
      try {
        const d = await fnRef.current();
        if (!alive) return;
        setData(d); setError(null); setLoading(false);
        if (pollMs && !(stop && stop(d))) timer = window.setTimeout(run, pollMs);
      } catch (e) { if (alive) { setError((e as Error).message); setLoading(false); } }
    };
    setLoading(true); run();
    return () => { alive = false; if (timer) clearTimeout(timer); };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { data, error, loading };
}
export const fmtMs = (ms: number | null | undefined) => ms == null ? "—" : ms < 1000 ? `${ms.toFixed(0)} ms` : `${(ms / 1000).toFixed(2)} s`;
export const pct = (x: number | null | undefined) => x == null ? "—" : `${(x * 100).toFixed(1)}%`;
export const usd = (x: number | null | undefined) => x == null ? "—" : `$${x.toFixed(4)}`;
export const fmtDate = (s: string) => new Date(s).toLocaleString();
