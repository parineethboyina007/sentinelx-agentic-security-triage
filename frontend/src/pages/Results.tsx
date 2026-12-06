import { AlertTriangle, CheckCircle2, HelpCircle } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { api } from "../api";
import { Badge, Card, Empty, ErrorBox, ModeBadge, SeverityBadge, SourceBadge, SyntheticBadge, VerdictBadge, fmtMs, pct, usd, useAsync } from "../components/ui";
import type { Indicator, ToolSection } from "../types";

const List = ({ items, empty }: { items: string[]; empty: string }) => items.length === 0 ? <p className="text-sm text-slate-500">{empty}</p> :
  <ul className="list-disc space-y-1 pl-5 text-sm text-slate-300">{items.map((x, i) => <li key={i}>{x}</li>)}</ul>;

function Indicators({ sections }: { sections: ToolSection[] }) {
  const all: Indicator[] = sections.flatMap((s) => s.indicators);
  const unavailable = sections.flatMap((s) => s.unavailable);
  return (<div className="space-y-2">
    {sections.map((s, i) => <p key={i} className="text-sm text-slate-300">{s.summary}</p>)}
    {all.length > 0 && <ul className="space-y-1.5">{all.map((x, i) => (
      <li key={i} className="flex flex-wrap items-center gap-2 rounded border border-ink-700 bg-ink-900/60 px-2.5 py-1.5 text-sm">
        <Badge cls={x.weight >= 0 ? "bg-red-500/10 text-red-300 border-red-500/30" : "bg-emerald-500/10 text-emerald-300 border-emerald-500/30"}>{x.weight > 0 ? "+" : ""}{x.weight}</Badge>
        <span className="text-slate-200">{x.description}</span><SourceBadge source={x.source} verified={x.verified} label={x.source_label} />
        {x.evidence && <code className="text-xs text-slate-500">{x.evidence.slice(0, 120)}</code>}
      </li>))}</ul>}
    {unavailable.length > 0 && <div className="space-y-0.5 text-xs text-amber-300/90">{unavailable.map((u, i) => <div key={i}><Badge cls="bg-amber-500/10 text-amber-300 border-amber-500/30">unavailable/unverified</Badge> {u}</div>)}</div>}
  </div>);
}

export default function Results() {
  const { id = "" } = useParams();
  const { data: d, error } = useAsync(() => api.get(id), [id], 1000, (x) => ["completed", "degraded", "failed"].includes(x.status));
  if (error) return <ErrorBox error={error} />;
  if (!d) return <div className="text-slate-400">Loading…</div>;
  const r = d.report;
  if (!r) return <Card title={d.alert_name}>{d.status === "failed" ? <ErrorBox error={`Investigation failed (${d.error ?? "unknown"})`} /> : <p className="text-slate-300">Investigation {d.status}…</p>}</Card>;
  const sec = r.sections;
  const cov = Object.entries(r.evidence_coverage);
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div><h1 className="text-xl font-semibold text-white">{d.alert_name}</h1>
          <p className="text-sm text-slate-400">{d.alert.sender} · {d.subject || "(no subject)"}</p>
          <div className="mt-2 flex flex-wrap gap-2"><ModeBadge mode={r.mode} />{r.model && <Badge cls="bg-ink-700 text-slate-300 border-ink-600">{r.model}</Badge>}
            {d.is_synthetic_demo && <SyntheticBadge>synthetic demo alert</SyntheticBadge>}<SyntheticBadge>synthetic intel · mock reputation</SyntheticBadge>
            {d.status === "degraded" && <Badge cls="bg-amber-500/15 text-amber-300 border-amber-500/30">degraded: {r.termination_reason}</Badge>}</div></div>
        <Link to={`/investigations/${id}/trace`} className="btn-ghost">Agent execution trace →</Link>
      </div>
      {(r.fallback_reason || d.fallback_reason) && <div className="rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">ⓘ {r.fallback_reason ?? d.fallback_reason}</div>}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <div className="card p-4"><div className="label">Verdict</div><div className="mt-2"><VerdictBadge v={r.verdict} /></div></div>
        <div className="card p-4"><div className="label">Risk score (deterministic)</div><div className="mt-1 text-3xl font-semibold">{r.risk_score}<span className="text-sm text-slate-500"> / 100</span></div>
          <div className="mt-2 h-1.5 rounded bg-ink-700"><div className="h-1.5 rounded bg-accent" style={{ width: `${r.risk_score}%` }} /></div></div>
        <div className="card p-4"><div className="label">Severity</div><div className="mt-2"><SeverityBadge s={r.severity} /></div></div>
        <div className="card p-4"><div className="label">Confidence (evidence coverage)</div><div className="mt-1 text-3xl font-semibold">{pct(r.confidence)}</div><div className="mt-1 text-xs text-slate-500">{r.confidence_basis}</div></div>
      </div>
      <Card title="Investigation summary" right={<Badge cls="bg-ink-700 text-slate-300 border-ink-600">{r.summary_source === "llm" ? "written by Claude" : "deterministic template"}</Badge>}>
        <p className="text-sm leading-relaxed text-slate-200">{r.summary}</p>
        {r.notes.map((n, i) => <p key={i} className="mt-2 text-xs text-slate-500">{n}</p>)}
        {(r.scoring_notes ?? []).map((n, i) => <p key={`s${i}`} className="mt-2 text-xs text-sky-300/90">Scoring note: {n}</p>)}
        <div className="mt-3 flex flex-wrap gap-2">{cov.map(([k, v]) => <Badge key={k} cls={v === null ? "bg-ink-700 text-slate-500 border-ink-600" : v ? "bg-emerald-500/10 text-emerald-300 border-emerald-500/30" : "bg-amber-500/10 text-amber-300 border-amber-500/30"}>{k}: {v === null ? "n/a" : v ? "examined" : "not examined"}</Badge>)}</div>
      </Card>
      {(r.does_not_prove?.length ?? 0) > 0 && <Card title={<span className="flex items-center gap-2"><AlertTriangle className="h-4 w-4 text-amber-400" />What this result does not prove</span>}
        right={<Badge cls="bg-ink-700 text-slate-300 border-ink-600">confidence {pct(r.confidence)}</Badge>}>
        <List items={r.does_not_prove!} empty="" /></Card>}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title={<span className="flex items-center gap-2"><CheckCircle2 className="h-4 w-4 text-emerald-400" />Confirmed findings & supporting evidence</span>}><List items={r.supporting_evidence} empty="No suspicious indicators were found in the examined evidence." /></Card>
        <Card title="Contradicting evidence"><List items={r.contradicting_evidence} empty="None recorded." /></Card>
        <Card title={<span className="flex items-center gap-2"><HelpCircle className="h-4 w-4 text-amber-400" />Missing information</span>}><List items={r.missing_information} empty="No gaps identified." /></Card>
        <Card title="Recommended actions (for a human responder)"><List items={r.recommended_actions} empty="—" />
          <p className="mt-2 text-xs text-slate-500">Nothing is executed automatically; containment requires explicit human authorization.</p></Card>
      </div>
      {r.llm_assessment && (
        <Card title={<span className="flex items-center gap-2"><AlertTriangle className="h-4 w-4 text-violet-300" />Claude’s qualitative assessment (not used for score or verdict)</span>}>
          <div className="grid gap-4 md:grid-cols-2">
            <div><div className="label mb-1">Hypotheses — unverified inference</div><List items={r.llm_assessment.hypotheses} empty="None offered." /></div>
            <div><div className="label mb-1">Model-reported key findings</div><List items={r.llm_assessment.key_findings} empty="None offered." /></div>
            <div><div className="label mb-1">Model-suggested actions</div><List items={r.llm_assessment.recommended_actions} empty="None offered." /></div>
            <div><div className="label mb-1">Model-noted gaps</div><List items={r.llm_assessment.missing_information} empty="None offered." /></div></div>
        </Card>)}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Email analysis">{sec.email_analysis.length ? <Indicators sections={sec.email_analysis} /> : <Empty>Check not performed.</Empty>}</Card>
        <Card title="URL analysis">{sec.url_analysis.length ? <Indicators sections={sec.url_analysis} /> : <Empty>No URLs analysed.</Empty>}</Card>
        <Card title="Domain intelligence">{sec.domain_intelligence.length ? <Indicators sections={sec.domain_intelligence} /> : <Empty>No domain checks performed.</Empty>}</Card>
        <Card title="Threat indicators (local SYNTHETIC intelligence)">{sec.threat_indicators.length ? <Indicators sections={sec.threat_indicators} /> : <Empty>No threat-intel checks performed.</Empty>}
          <p className="mt-2 text-xs text-slate-500">Matches come from an invented demonstration dataset, not real-world intelligence. A miss is not evidence of safety.</p></Card>
        {sec.attachments.length > 0 && <Card title="Attachment metadata"><Indicators sections={sec.attachments} /></Card>}
        <Card title="Risk breakdown (transparent scoring)">
          <table className="w-full text-sm"><thead><tr className="label text-left"><th className="pb-1">Signal</th><th>Category</th><th>×</th><th className="text-right">Weight</th></tr></thead>
            <tbody>{r.risk_breakdown.map((b) => <tr key={b.code} className="border-t border-ink-700"><td className="py-1 font-mono text-xs">{b.code}</td><td className="text-slate-400">{b.category}</td><td>{b.occurrences}</td>
              <td className={`text-right ${b.effective_weight >= 0 ? "text-red-300" : "text-emerald-300"}`}>{b.effective_weight > 0 ? "+" : ""}{b.effective_weight}</td></tr>)}</tbody></table>
          {r.risk_breakdown.length === 0 && <p className="text-sm text-slate-500">No signals contributed.</p>}
        </Card>
      </div>
      <Card title="Evidence timeline">
        <ol className="space-y-2 border-l border-ink-600 pl-4">{r.evidence_timeline.map((t, i) => (
          <li key={i} className="relative text-sm"><span className="absolute -left-[21px] top-1.5 h-2 w-2 rounded-full bg-accent" />
            <span className="text-slate-500">{t.agent}</span> · <span className="font-mono text-xs text-slate-300">{t.tool}</span><div className="text-slate-300">{t.summary}</div></li>))}</ol>
      </Card>
      <p className="text-xs text-slate-500">Duration {fmtMs(d.duration_ms)} · {d.llm_calls} LLM call(s) · {d.tool_calls} tool call(s) · {d.input_tokens + d.output_tokens} tokens · est. cost {usd(d.cost_usd)} · raw email body not stored (sha256 {d.alert.body_sha256.slice(0, 12)}…)</p>
    </div>
  );
}
