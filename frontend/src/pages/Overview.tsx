import { Link } from "react-router-dom";
import { Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api";
import { Badge, Card, Empty, ErrorBox, ModeBadge, SEV_COLORS, SeverityBadge, Stat, SyntheticBadge, VerdictBadge, fmtDate, fmtMs, pct, useAsync } from "../components/ui";

const tip = { contentStyle: { background: "#0e1424", border: "1px solid #2a3556", borderRadius: 6, fontSize: 12 } };

export default function Overview() {
  const { data: s, error, loading } = useAsync(() => api.stats(), [], 5000);
  const { data: st } = useAsync(() => api.status(), [], 15000);
  if (error) return <ErrorBox error={`Could not load dashboard: ${error}`} />;
  if (loading || !s) return <div className="text-slate-400">Loading…</div>;
  const ev = s.latest_evaluation;
  const sev = Object.entries(s.severity_distribution).map(([name, value]) => ({ name, value: value as number }));
  return (
    <div className="space-y-6">
      <div className="flex items-end justify-between">
        <div><h1 className="text-xl font-semibold text-white">Overview</h1><p className="text-sm text-slate-400">All figures are computed live from stored investigations.</p></div>
        <Link to="/new" className="btn">New investigation</Link>
      </div>
      {st && <div className="card flex flex-wrap items-center gap-3 px-4 py-2.5 text-sm">
        <span className="label">Current mode</span>
        {st.claude.state === "error" || !st.claude.configured ? <ModeBadge mode="deterministic_demo" /> : <ModeBadge mode="agentic_llm" />}
        <span className="text-slate-400">{st.claude.label}</span>
        <span className="ml-auto flex flex-wrap items-center gap-2 text-xs text-slate-500">Intelligence: <SyntheticBadge>local synthetic</SyntheticBadge><SyntheticBadge>mock reputation</SyntheticBadge>
          {!st.integrations.live_external_integrations_configured && <Badge cls="bg-ink-700 text-slate-300 border-ink-600">no live external intel</Badge>}</span>
        {!st.claude.configured && <span className="basis-full text-xs text-slate-500">Claude-assisted mode is off. Set <code>ANTHROPIC_API_KEY</code> in <code>backend/.env</code> and restart, or explore the deterministic <Link className="text-accent" to="/new">demo scenarios</Link>.</span>}
      </div>}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Total investigations" value={s.total_investigations} sub={`${s.in_progress} in progress · ${s.failed} failed`} />
        <Stat label="Malicious" value={<span className="text-red-300">{s.malicious}</span>} />
        <Stat label="Suspicious" value={<span className="text-amber-300">{s.suspicious}</span>} />
        <Stat label="Benign" value={<span className="text-emerald-300">{s.benign}</span>} sub={`${s.insufficient_evidence} insufficient evidence`} />
        <Stat label="Avg latency" value={fmtMs(s.avg_latency_ms)} />
        <Stat label="Avg risk score" value={s.avg_risk_score ?? "—"} />
        <Stat label="Precision (latest eval)" value={pct(ev?.precision)} sub={ev ? `${ev.config} · n=${ev.dataset_size}` : "no evaluation run yet"} />
        <Stat label="Recall (latest eval)" value={pct(ev?.recall)} sub={ev ? <Link className="text-accent" to="/evaluation">details</Link> : <Link className="text-accent" to="/evaluation">run evaluation</Link>} />
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <Card title="Investigations, last 14 days" className="lg:col-span-2">
          {s.total_investigations === 0 ? <Empty>No investigations yet. Start one from “New Investigation”.</Empty> :
            <ResponsiveContainer width="100%" height={260}><LineChart data={s.trend}>
              <CartesianGrid stroke="#1c2540" /><XAxis dataKey="date" tickFormatter={(d) => d.slice(5)} stroke="#64748b" fontSize={11} />
              <YAxis allowDecimals={false} stroke="#64748b" fontSize={11} /><Tooltip {...tip} /><Legend wrapperStyle={{ fontSize: 12 }} />
              <Line type="monotone" dataKey="total" stroke="#6d8dff" strokeWidth={2} dot={false} />
              <Line type="monotone" dataKey="malicious" stroke="#f87171" dot={false} /><Line type="monotone" dataKey="suspicious" stroke="#fbbf24" dot={false} />
              <Line type="monotone" dataKey="benign" stroke="#34d399" dot={false} />
            </LineChart></ResponsiveContainer>}
        </Card>
        <Card title="Severity distribution">
          {s.completed === 0 ? <Empty>No completed investigations.</Empty> :
            <ResponsiveContainer width="100%" height={260}><BarChart data={sev} layout="vertical" margin={{ left: 20 }}>
              <XAxis type="number" allowDecimals={false} stroke="#64748b" fontSize={11} /><YAxis type="category" dataKey="name" stroke="#94a3b8" fontSize={11} width={80} />
              <Tooltip {...tip} cursor={{ fill: "#1c2540" }} /><Bar dataKey="value" radius={[0, 3, 3, 0]}>{sev.map((e) => <Cell key={e.name} fill={SEV_COLORS[e.name]} />)}</Bar>
            </BarChart></ResponsiveContainer>}
        </Card>
      </div>
      <Card title="Recent activity" right={<Link to="/history" className="text-xs text-accent">View all</Link>}>
        {s.recent.length === 0 ? <Empty>Nothing yet.</Empty> : (
          <table className="w-full text-sm"><thead className="text-left"><tr className="label"><th className="pb-2">Alert</th><th>Verdict</th><th>Severity</th><th>Risk</th><th>When</th></tr></thead>
            <tbody>{s.recent.map((r: any) => (
              <tr key={r.id} className="border-t border-ink-700">
                <td className="py-2"><Link className="text-slate-100 hover:text-accent" to={`/investigations/${r.id}`}>{r.alert_name}</Link> <ModeBadge mode={r.mode} /></td>
                <td><VerdictBadge v={r.verdict} /></td><td><SeverityBadge s={r.severity} /></td><td>{r.risk_score ?? "—"}</td><td className="text-slate-400">{fmtDate(r.created_at)}</td>
              </tr>))}</tbody></table>)}
      </Card>
    </div>
  );
}
