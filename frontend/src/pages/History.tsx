import { Search } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Card, Empty, ErrorBox, ModeBadge, SeverityBadge, VerdictBadge, fmtDate, fmtMs, useAsync } from "../components/ui";

const PAGE = 25;
export default function HistoryPage() {
  const [q, setQ] = useState(""); const [verdict, setVerdict] = useState(""); const [severity, setSeverity] = useState("");
  const [from, setFrom] = useState(""); const [to, setTo] = useState(""); const [page, setPage] = useState(0);
  const qs = new URLSearchParams({ limit: String(PAGE), offset: String(page * PAGE) });
  if (q) qs.set("q", q); if (verdict) qs.set("verdict", verdict); if (severity) qs.set("severity", severity);
  if (from) qs.set("date_from", new Date(from).toISOString()); if (to) qs.set("date_to", new Date(to + "T23:59:59").toISOString());
  const { data, error } = useAsync(() => api.list(qs.toString()), [qs.toString()], 5000);
  const reset = () => setPage(0);
  return (
    <div className="space-y-5">
      <h1 className="text-xl font-semibold text-white">Investigation history</h1>
      <Card><div className="grid gap-3 md:grid-cols-5">
        <div className="relative md:col-span-2"><Search className="absolute left-2.5 top-2.5 h-4 w-4 text-slate-500" /><input className="input pl-8" placeholder="Search name, subject, domain or id" value={q} onChange={(e) => { setQ(e.target.value); reset(); }} /></div>
        <select className="input" value={verdict} onChange={(e) => { setVerdict(e.target.value); reset(); }}><option value="">All verdicts</option><option value="malicious">Malicious</option><option value="suspicious">Suspicious</option><option value="benign">Benign</option><option value="insufficient_evidence">Insufficient evidence</option></select>
        <select className="input" value={severity} onChange={(e) => { setSeverity(e.target.value); reset(); }}><option value="">All severities</option>{["Critical", "High", "Medium", "Low", "Informational"].map((s) => <option key={s}>{s}</option>)}</select>
        <div className="flex gap-2"><input type="date" className="input" value={from} onChange={(e) => { setFrom(e.target.value); reset(); }} aria-label="From date" /><input type="date" className="input" value={to} onChange={(e) => { setTo(e.target.value); reset(); }} aria-label="To date" /></div>
      </div></Card>
      <ErrorBox error={error} />
      <Card>{!data ? <p className="text-slate-400">Loading…</p> : data.items.length === 0 ? <Empty>No investigations match these filters. Run one from “New Investigation” — the synthetic demo scenarios work without any API key.</Empty> : (
        <div className="overflow-x-auto"><table className="w-full text-sm"><thead className="text-left"><tr className="label"><th className="pb-2">Alert</th><th>Sender domain</th><th>Verdict</th><th>Severity</th><th>Risk</th><th>Mode</th><th>Duration</th><th>Date</th><th /></tr></thead>
          <tbody>{data.items.map((i) => (<tr key={i.id} className="border-t border-ink-700">
            <td className="py-2"><Link to={`/investigations/${i.id}`} className="text-slate-100 hover:text-accent">{i.alert_name}</Link><div className="text-xs text-slate-500">{i.subject}</div></td>
            <td className="text-slate-400">{i.sender_domain}</td><td><VerdictBadge v={i.verdict ?? i.status} /></td><td><SeverityBadge s={i.severity} /></td><td>{i.risk_score ?? "—"}</td>
            <td><ModeBadge mode={i.mode} />{i.fallback_reason && <div className="mt-1 text-[11px] text-amber-300" title={i.fallback_reason}>fallback notice</div>}</td><td className="text-slate-400">{fmtMs(i.duration_ms)}</td><td className="text-slate-400">{fmtDate(i.created_at)}</td>
            <td><Link className="text-xs text-accent" to={`/investigations/${i.id}/trace`}>trace</Link></td></tr>))}</tbody></table></div>)}
        {data && <div className="mt-3 flex items-center justify-between text-xs text-slate-400"><span>{data.total} total</span>
          <span className="flex gap-2"><button className="btn-ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</button><button className="btn-ghost" disabled={(page + 1) * PAGE >= data.total} onClick={() => setPage(page + 1)}>Next</button></span></div>}
      </Card>
    </div>
  );
}
