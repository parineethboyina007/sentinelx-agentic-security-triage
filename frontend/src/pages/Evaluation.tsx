import { FlaskConical } from "lucide-react";
import { useState } from "react";
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api";
import { Link } from "react-router-dom";
import { Badge, Card, Empty, ErrorBox, Stat, SyntheticBadge, fmtMs, pct, usd, useAsync } from "../components/ui";

const TITLES: Record<string, string> = { deterministic_baseline: "Deterministic baseline (rules, no LLM)", agentic_llm: "Agentic LLM-assisted (Claude tool use)" };
const tip = { contentStyle: { background: "#0e1424", border: "1px solid #2a3556", borderRadius: 6, fontSize: 12 } };

function Confusion({ m }: { m: any }) {
  const cell = (v: number, good: boolean, label: string) => <div className={`rounded-md border p-3 text-center ${good ? "border-emerald-500/30 bg-emerald-500/10" : "border-red-500/30 bg-red-500/10"}`}><div className="text-2xl font-semibold">{v}</div><div className="text-[11px] text-slate-400">{label}</div></div>;
  return (<div className="grid grid-cols-[auto_1fr_1fr] items-center gap-2 text-xs text-slate-400">
    <span /><span className="text-center">Predicted threat</span><span className="text-center">Predicted non-threat</span>
    <span>Actually malicious</span>{cell(m.tp, true, "true positive")}{cell(m.fn, false, "false negative")}
    <span>Actually benign</span>{cell(m.fp, false, "false positive")}{cell(m.tn, true, "true negative")}</div>);
}

function RunPanel({ run, meta }: { run: any; meta: any }) {
  if (!run) return <Card title={TITLES.agentic_llm}><Empty>Not run yet.</Empty></Card>;
  if (run.status === "skipped") return <Card title={TITLES[run.config]}><Empty>{run.notes}</Empty></Card>;
  if (run.status === "running") return <Card title={TITLES[run.config]}><p className="text-sm text-slate-400">Running… results appear when finished.</p></Card>;
  if (run.status === "failed" || !run.metrics) return <Card title={TITLES[run.config]}><ErrorBox error={`Run failed: ${run.notes}`} /></Card>;
  const m = run.metrics;
  return (
    <Card title={TITLES[run.config]} right={<Badge cls="bg-ink-700 text-slate-300 border-ink-600">{new Date(run.created_at).toLocaleString()}</Badge>}>
      <p className="mb-3 text-xs text-slate-400">{m.conditions} · Evaluated {m.dataset.evaluated} of {meta.size} synthetic alerts ({Object.entries(m.dataset.label_counts).map(([k, v]) => `${v} ${k}`).join(", ")}).</p>
      <div className="grid grid-cols-2 gap-2 md:grid-cols-4"><Stat label="Accuracy" value={pct(m.accuracy)} /><Stat label="Precision" value={pct(m.precision)} /><Stat label="Recall" value={pct(m.recall)} /><Stat label="F1" value={pct(m.f1)} /></div>
      <div className="mt-3 grid grid-cols-2 gap-2 md:grid-cols-4"><Stat label="False-positive rate" value={pct(m.false_positive_rate)} /><Stat label="False-negative rate" value={pct(m.false_negative_rate)} />
        <Stat label="Abstentions" value={m.abstentions} sub="insufficient evidence" /><Stat label="Completion rate" value={pct(m.investigation_completion_rate)} sub={`tool success ${pct(m.tool_call_success_rate)}`} /></div>
      <div className="mt-4 grid gap-4 md:grid-cols-2"><div><div className="label mb-2">Confusion matrix</div><Confusion m={m} /></div>
        <div><div className="label mb-2">Latency & cost</div><table className="w-full text-sm"><tbody>
          <tr><td className="text-slate-400">Latency avg / p50 / p95</td><td className="text-right">{fmtMs(m.latency_ms.avg)} / {fmtMs(m.latency_ms.p50)} / {fmtMs(m.latency_ms.p95)}</td></tr>
          <tr><td className="text-slate-400">Avg tokens / alert</td><td className="text-right">{m.tokens.avg_total ?? "—"} <span className="text-slate-500">({m.tokens.avg_input} in / {m.tokens.avg_output} out)</span></td></tr>
          <tr><td className="text-slate-400">Estimated cost (total / per alert)</td><td className="text-right">{usd(m.estimated_cost_usd_total)} / {usd(m.estimated_cost_usd_per_alert)}</td></tr>
          <tr><td className="text-slate-400">Avg tool calls / alert</td><td className="text-right">{m.avg_tool_calls}</td></tr>
          <tr><td className="text-slate-400">Avg evidence coverage</td><td className="text-right">{pct(m.avg_evidence_coverage)}</td></tr></tbody></table>
          {run.config === "deterministic_baseline" && <p className="mt-1 text-xs text-slate-500">Deterministic run: no tokens, no API cost.</p>}</div></div>
      <div className="mt-4"><div className="label mb-1">Results by scenario category ({run.config === "deterministic_baseline" ? "deterministic" : "agentic"})</div>
        <div className="grid gap-x-6 gap-y-0.5 text-sm md:grid-cols-2">{Object.entries(m.by_category).map(([k, v]: any) => <div key={k} className="flex justify-between border-b border-ink-700 py-1"><span className="text-slate-300">{k}</span><span className={v.accuracy === 1 ? "text-slate-400" : "text-amber-300"}>{v.correct}/{v.n} · {pct(v.accuracy)}</span></div>)}</div></div>
      {m.misclassified.length > 0 && <details className="mt-4"><summary className="cursor-pointer text-sm text-slate-300">Misclassified alerts ({m.misclassified.length})</summary>
        <table className="mt-2 w-full text-xs"><thead><tr className="label text-left"><th>ID</th><th>Category</th><th>Truth</th><th>Predicted</th><th>Score</th></tr></thead>
          <tbody>{m.misclassified.map((r: any) => <tr key={r.id} className="border-t border-ink-700"><td className="py-1 font-mono">{r.id}</td><td>{r.category}</td><td>{r.label}</td><td>{r.predicted}</td><td>{r.risk_score}</td></tr>)}</tbody></table></details>}
    </Card>);
}

export default function Evaluation() {
  const [dataset, setDataset] = useState<"primary" | "holdout">("primary");
  const [limit, setLimit] = useState(""); const [agentic, setAgentic] = useState(false); const [busy, setBusy] = useState(false); const [err, setErr] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const { data: view, error } = useAsync(() => api.evalLatest(dataset), [tick, dataset], 2000, (d) => !Object.values(d.runs).some((r: any) => r?.status === "running"));
  const run = async () => {
    setBusy(true); setErr(null);
    try { await api.evaluate({ configs: agentic ? ["deterministic_baseline", "agentic_llm"] : ["deterministic_baseline"], limit: limit ? Number(limit) : null, dataset }); setTick((t) => t + 1); }
    catch (e) { setErr((e as Error).message); } finally { setBusy(false); }
  };
  if (error) return <ErrorBox error={error} />;
  if (!view) return <div className="text-slate-400">Loading…</div>;
  const b = view.runs.deterministic_baseline?.metrics, a = view.runs.agentic_llm?.metrics;
  const cmp = b && a ? ["accuracy", "precision", "recall", "f1"].map((k) => ({ metric: k, baseline: (b[k] ?? 0) * 100, agentic: (a[k] ?? 0) * 100 })) : null;
  return (
    <div className="space-y-5">
      <div><h1 className="text-xl font-semibold text-white">AI evaluation</h1>
        <p className="text-sm text-slate-400">Identical labelled data through both configurations. Nothing shown here is pre-filled: every number comes from a stored evaluation run.</p></div>
      <Card title={<span className="flex items-center gap-2"><FlaskConical className="h-4 w-4 text-accent" />Dataset & conditions</span>}>
        <p className="text-sm text-slate-300"><b>{view.dataset.name}</b> · {view.dataset.size} synthetic alerts · seed {view.dataset.seed}</p>
        <div className="mt-1 flex items-start gap-2"><SyntheticBadge>synthetic data</SyntheticBadge><p className="text-xs text-amber-300/90">{view.dataset.warning}</p></div><p className="mt-1 text-xs text-slate-500">{view.dataset.positive_class}</p>
        <p className="mt-3 rounded-md border border-ink-700 bg-ink-900/60 p-2.5 text-xs text-slate-300">Both modes use the same tools, rules and deterministic scoring engine on identical data. Any difference between them should come from <b>which tools Claude chose to run (evidence coverage)</b>, not from Claude changing verdicts — it cannot. Compare “avg evidence coverage” and tool-call counts alongside accuracy.</p>
        <div className="mt-3 grid gap-2 text-xs text-slate-400 md:grid-cols-2">{Object.entries(view.explanation).map(([k, v]) => <div key={k}><b className="text-slate-300">{TITLES[k]}:</b> {v as string}</div>)}</div>
      </Card>
      <Card title="Run evaluation"><div className="flex flex-wrap items-end gap-3">
        <label className="space-y-1"><span className="label">Limit (optional, first N alerts)</span><input className="input w-40" type="number" min={1} value={limit} onChange={(e) => setLimit(e.target.value)} placeholder="all" /></label>
        <label className="space-y-1"><span className="label">Dataset</span><select className="input w-56" value={dataset} onChange={(e) => setDataset(e.target.value as any)}><option value="primary">Primary (116 alerts)</option><option value="holdout">Holdout (30 alerts, different wording)</option></select></label>
        <label className={`flex items-center gap-2 text-sm ${view.claude_configured ? "" : "opacity-60"}`}><input type="checkbox" disabled={!view.claude_configured} checked={agentic && view.claude_configured} onChange={(e) => setAgentic(e.target.checked)} />Include Claude-assisted run <span className="text-xs text-slate-500">(real API calls; incurs cost)</span></label>
        <button className="btn" disabled={busy} onClick={run}>{busy ? "Starting…" : "Run evaluation"}</button></div>
        {!view.claude_configured && <p className="mt-2 text-xs text-slate-500">Claude-assisted evaluation is disabled because no Anthropic API key is configured (set <code>ANTHROPIC_API_KEY</code> in <code>backend/.env</code> and restart). Only the deterministic baseline can run; no agentic numbers are shown or invented.</p>}
        <ErrorBox error={err} /></Card>
      {cmp && <Card title="Side-by-side (same data)"><ResponsiveContainer width="100%" height={220}><BarChart data={cmp}><CartesianGrid stroke="#1c2540" /><XAxis dataKey="metric" stroke="#64748b" fontSize={11} /><YAxis domain={[0, 100]} stroke="#64748b" fontSize={11} /><Tooltip {...tip} formatter={(v: number) => `${v.toFixed(1)}%`} /><Legend wrapperStyle={{ fontSize: 12 }} />
        <Bar dataKey="baseline" fill="#64748b" /><Bar dataKey="agentic" fill="#8b7bff" /></BarChart></ResponsiveContainer></Card>}
      {!view.runs.deterministic_baseline && !view.runs.agentic_llm ? <Empty>No evaluation has been run on this dataset yet. Click “Run evaluation” — the deterministic baseline needs no API key.</Empty> : <div className="space-y-4">
        <RunPanel run={view.runs.deterministic_baseline} meta={view.dataset} /><RunPanel run={view.runs.agentic_llm} meta={view.dataset} /></div>}
    </div>
  );
}
