import { Bot, Cpu, ShieldAlert, Wrench } from "lucide-react";
import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import { Badge, Card, Empty, ErrorBox, ModeBadge, OriginBadge, Stat, fmtMs, usd, useAsync } from "../components/ui";
import type { Trace } from "../types";

const KIND: Record<Trace["kind"], { label: string; icon: any; cls: string }> = {
  llm_call: { label: "LLM call", icon: Cpu, cls: "text-violet-300" }, tool_call: { label: "Tool call", icon: Wrench, cls: "text-sky-300" },
  orchestrator_decision: { label: "Orchestrator", icon: Bot, cls: "text-accent" }, guard: { label: "Guard", icon: ShieldAlert, cls: "text-amber-300" },
};

export default function TracePage() {
  const { id = "" } = useParams();
  const { data, error } = useAsync(async () => ({ t: await api.traces(id), inv: await api.get(id) }), [id], 1500, (d) => ["completed", "degraded", "failed"].includes(d.inv.status));
  const [open, setOpen] = useState<string | null>(null);
  const [filter, setFilter] = useState<string>("all");
  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="text-slate-400">Loading…</div>;
  const { t, inv } = data;
  const maxDur = Math.max(1, ...t.traces.map((x) => x.duration_ms));
  const FILTERS: [string, string, (x: Trace) => boolean][] = [
    ["all", "All events", () => true], ["llm_call", "LLM calls", (x) => x.kind === "llm_call"], ["tool_call", "Tool calls", (x) => x.kind === "tool_call"],
    ["orchestrator_decision", "Orchestrator decisions", (x) => x.kind === "orchestrator_decision"], ["guard", "Guardrail events", (x) => x.kind === "guard"],
    ["failures", "Failures & retries", (x) => !x.success || x.retry_count > 0],
  ];
  const active = FILTERS.find((f) => f[0] === filter) ?? FILTERS[0];
  const rows = t.traces.filter(active[2]);
  return (
    <div className="space-y-5">
      <div className="flex items-start justify-between"><div><h1 className="text-xl font-semibold text-white">Agent execution trace</h1>
        <p className="text-sm text-slate-400">{inv.alert_name} · <Link className="text-accent" to={`/investigations/${id}`}>results</Link></p>
        <div className="mt-2 flex gap-2"><ModeBadge mode={t.mode} /><Badge cls="bg-ink-700 text-slate-300 border-ink-600">{inv.status}{inv.termination_reason && inv.termination_reason !== inv.status ? ` · ${inv.termination_reason}` : ""}</Badge></div></div></div>
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-6">
        <Stat label="Steps" value={t.totals.steps} /><Stat label="LLM calls" value={t.totals.llm_calls} /><Stat label="Tool calls" value={t.totals.tool_calls} sub={`${t.totals.guards} guard events`} />
        <Stat label="Failures / retries" value={`${t.totals.failures} / ${t.totals.retries}`} /><Stat label="Tokens in / out" value={`${t.totals.input_tokens} / ${t.totals.output_tokens}`} />
        <Stat label="Est. cost" value={usd(t.totals.cost_usd)} sub={t.mode === "agentic_llm" ? "from configured token prices" : "no tokens used"} />
      </div>
      <div className="rounded-md border border-ink-700 bg-ink-800/60 px-4 py-2.5 text-xs text-slate-400">
        {t.mode === "agentic_llm"
          ? <>Tool calls tagged <OriginBadge by="claude" /> were selected by Claude through native tool use. <OriginBadge by="guardrail" /> events are deterministic safety checks. Score, severity and verdict are computed by deterministic rules, not by Claude.</>
          : <>This investigation did <b>not</b> use Claude. Tool calls tagged <OriginBadge by="deterministic_playbook" /> ran from a fixed rule-based playbook{inv.fallback_reason ? ` (${inv.fallback_reason.replace(/\.\)/g, ")").replace(/\.$/, "")})` : ""}.</>}
        <span className="ml-2 text-slate-500">({t.totals.claude_initiated} Claude-initiated · {t.totals.playbook_initiated} playbook-initiated events)</span>
      </div>
      <Card title="Execution steps" right={<div className="flex flex-wrap gap-1">{FILTERS.map(([k, label, fn]) => (
        <button key={k} onClick={() => setFilter(k)} className={`rounded border px-2 py-1 text-xs ${filter === k ? "border-accent bg-accent/10 text-white" : "border-ink-600 text-slate-400 hover:bg-ink-700"}`}>{label} <span className="text-slate-500">{t.traces.filter(fn).length}</span></button>))}</div>}>
        {rows.length === 0 ? <Empty>No events match this filter.</Empty> : <ol className="space-y-2">{rows.map((x) => {
          const K = KIND[x.kind]; const Icon = K.icon; const isOpen = open === x.trace_id;
          return (<li key={x.trace_id} className={`rounded-md border ${x.success ? "border-ink-700" : "border-amber-500/30"} bg-ink-900/50`}>
            <button className="flex w-full items-center gap-3 px-3 py-2 text-left" onClick={() => setOpen(isOpen ? null : x.trace_id)}>
              <span className="w-6 text-xs text-slate-500">#{x.step}</span><Icon className={`h-4 w-4 shrink-0 ${K.cls}`} />
              <span className="min-w-0 flex-1"><span className="text-sm text-slate-100">{x.tool_name ?? K.label}</span><span className="ml-2 text-xs text-slate-500">{x.agent}</span><span className="ml-2"><OriginBadge by={x.initiated_by} /></span>
                <span className="block truncate text-xs text-slate-400">{x.output_summary || x.error}</span></span>
              {x.kind === "guard" && x.error && <Badge cls="bg-ink-700 text-slate-300 border-ink-600">{x.error}</Badge>}
              {!x.success && <Badge cls="bg-amber-500/10 text-amber-300 border-amber-500/30">{x.kind === "guard" ? "blocked" : "failed"}</Badge>}
              {x.retry_count > 0 && <Badge cls="bg-ink-700 text-slate-300 border-ink-600">{x.retry_count} retr{x.retry_count > 1 ? "ies" : "y"}</Badge>}
              <span className="w-28"><span className="block text-right text-xs text-slate-400">{fmtMs(x.duration_ms)}</span><span className="block h-1 rounded bg-ink-700"><span className="block h-1 rounded bg-accent/70" style={{ width: `${Math.max(2, (x.duration_ms / maxDur) * 100)}%` }} /></span></span>
            </button>
            {isOpen && <div className="space-y-2 border-t border-ink-700 px-3 py-2 text-xs">
              <div className="grid gap-2 md:grid-cols-2"><div><span className="label">Started</span><div>{new Date(x.started_at).toISOString()}</div></div><div><span className="label">Ended</span><div>{new Date(x.ended_at).toISOString()}</div></div></div>
              {Object.keys(x.arguments).length > 0 && <div><span className="label">{x.kind === "llm_call" ? "Request metadata (no prompt or email content stored)" : "Validated arguments (redacted)"}</span><pre className="mt-1 overflow-x-auto rounded bg-ink-950 p-2">{JSON.stringify(x.arguments, null, 2)}</pre></div>}
              {x.model && <div><span className="label">Model</span> {x.model} · {x.input_tokens} in / {x.output_tokens} out · {usd(x.cost_usd)}</div>}
              {x.error && <div className={x.kind === "guard" && x.success ? "text-slate-400" : "text-amber-300"}>{x.kind === "guard" ? "Guardrail code" : "Error"}: {x.error}</div>}
              <div><span className="label">Initiated by</span> <OriginBadge by={x.initiated_by} /></div>
              <div><span className="label">Output summary</span><div className="text-slate-300">{x.output_summary || "—"}</div></div></div>}
          </li>);
        })}</ol>}
      </Card>
    </div>
  );
}
