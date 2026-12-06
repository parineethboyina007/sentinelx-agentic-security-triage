import { FlaskConical, Plus, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api";
import { Badge, Card, ErrorBox, ModeBadge, OriginBadge, SyntheticBadge, fmtMs, useAsync } from "../components/ui";
import type { Sample } from "../types";

interface Att { filename: string; size_bytes: string; mime_type: string; sha256: string; password_protected: boolean; contains_macros: boolean }
const AUTH = ["", "pass", "fail", "softfail", "neutral", "none"];
const blank = {
  alert_name: "", sender_email: "", sender_display_name: "", reply_to: "", recipient_email: "", subject: "", body: "", sender_domain: "", urls: "",
  spf: "", dkim: "", dmarc: "", synthetic: false,
};
const Field = ({ label, children }: { label: string; children: React.ReactNode }) => <label className="block space-y-1"><span className="label">{label}</span>{children}</label>;

export default function NewInvestigation() {
  const [f, setF] = useState(blank);
  const [atts, setAtts] = useState<Att[]>([]);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [iid, setIid] = useState<string | null>(null);
  const [startMsg, setStartMsg] = useState<string>("");
  const [mode, setMode] = useState<"auto" | "deterministic">("auto");
  const [notice, setNotice] = useState<string | null>(null);
  const { data: status } = useAsync(() => api.status(), [], 15000);
  const claudeUp = !!status && status.available_modes.includes("claude_assisted") && status.claude.state !== "error";
  const { data: samples } = useAsync(() => api.samples());
  const set = (k: keyof typeof blank, v: any) => setF((p) => ({ ...p, [k]: v }));

  const load = (s: Sample) => {
    const a = s.alert;
    setF({ alert_name: a.alert_name, sender_email: a.sender_email, sender_display_name: a.sender_display_name ?? "", reply_to: a.reply_to ?? "", recipient_email: a.recipient_email ?? "",
      subject: a.subject ?? "", body: a.body ?? "", sender_domain: a.sender_domain ?? "", urls: (a.urls ?? []).join("\n"),
      spf: a.authentication_results?.spf ?? "", dkim: a.authentication_results?.dkim ?? "", dmarc: a.authentication_results?.dmarc ?? "", synthetic: true });
    setAtts((a.attachments ?? []).map((x: any) => ({ filename: x.filename, size_bytes: x.size_bytes?.toString() ?? "", mime_type: x.mime_type ?? "", sha256: x.sha256 ?? "", password_protected: !!x.password_protected, contains_macros: !!x.contains_macros })));
    setIid(null); setErr(null);
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault(); setBusy(true); setErr(null); setIid(null);
    const opt = (v: string) => (v.trim() ? v.trim() : null);
    const auth = f.spf || f.dkim || f.dmarc ? { spf: opt(f.spf), dkim: opt(f.dkim), dmarc: opt(f.dmarc) } : null;
    const payload = {
      alert_name: f.alert_name, sender_email: f.sender_email, sender_display_name: opt(f.sender_display_name), reply_to: opt(f.reply_to), recipient_email: opt(f.recipient_email),
      subject: f.subject, body: f.body, sender_domain: opt(f.sender_domain), urls: f.urls.split("\n").map((u) => u.trim()).filter(Boolean),
      attachments: atts.filter((a) => a.filename.trim()).map((a) => ({ filename: a.filename.trim(), size_bytes: a.size_bytes ? Number(a.size_bytes) : null, mime_type: opt(a.mime_type),
        sha256: opt(a.sha256), password_protected: a.password_protected || null, contains_macros: a.contains_macros || null })),
      authentication_results: auth, is_synthetic_demo: f.synthetic,
    };
    try { const r = await api.analyze(payload, mode); setIid(r.investigation_id); setStartMsg(r.message); setNotice(r.fallback_reason); } catch (e2) { setErr((e2 as Error).message); } finally { setBusy(false); }
  };

  return (
    <div className="space-y-6">
      <div><h1 className="text-xl font-semibold text-white">New investigation</h1><p className="text-sm text-slate-400">Submit an alert. Email content is treated as untrusted data and the raw body is never stored.</p></div>
      <Card title="Investigation mode">
        <div className="grid gap-3 md:grid-cols-2">
          <label className={`cursor-pointer rounded-md border p-3 text-sm ${mode === "auto" ? "border-accent bg-accent/5" : "border-ink-600"}`}>
            <input type="radio" name="mode" className="mr-2" checked={mode === "auto"} onChange={() => setMode("auto")} />
            <b>Auto — Claude-assisted when available</b>
            <p className="mt-1 text-xs text-slate-400">Claude chooses which tools to run (native tool use). Score, severity and verdict stay deterministic.</p>
            {!claudeUp && <p className="mt-1 text-xs text-amber-300">Claude is currently unavailable — this will run the deterministic playbook and say so.</p>}
          </label>
          <label className={`cursor-pointer rounded-md border p-3 text-sm ${mode === "deterministic" ? "border-accent bg-accent/5" : "border-ink-600"}`}>
            <input type="radio" name="mode" className="mr-2" checked={mode === "deterministic"} onChange={() => setMode("deterministic")} />
            <b>Deterministic baseline</b>
            <p className="mt-1 text-xs text-slate-400">Fixed rule-based tool sequence. No LLM, no tokens, no cost.</p>
          </label>
        </div>
        {!status?.claude.configured && <p className="mt-2 text-xs text-slate-500">To enable Claude-assisted mode, set ANTHROPIC_API_KEY in <code>backend/.env</code> and restart the backend. Until then use the synthetic demo scenarios below.</p>}
      </Card>
      <Card title={<span className="flex items-center gap-2"><FlaskConical className="h-4 w-4 text-accent" />Synthetic demo scenarios</span>}>
        <div className="flex flex-wrap gap-2">{samples?.samples.map((s) => <button key={s.id} type="button" title={s.description} onClick={() => load(s)} className="btn-ghost">{s.title}</button>)}</div>
        <p className="mt-2 text-xs text-slate-500">All samples are invented demonstrations; domains, hashes and intelligence matches are synthetic.</p>
      </Card>
      <form onSubmit={submit} className="space-y-4">
        <Card title="Alert">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Alert name"><input required className="input" value={f.alert_name} onChange={(e) => set("alert_name", e.target.value)} maxLength={200} /></Field>
            <Field label="Subject"><input className="input" value={f.subject} onChange={(e) => set("subject", e.target.value)} maxLength={500} /></Field>
            <Field label="Sender email"><input required className="input" value={f.sender_email} onChange={(e) => set("sender_email", e.target.value)} placeholder="name@domain.com" /></Field>
            <Field label="Sender display name"><input className="input" value={f.sender_display_name} onChange={(e) => set("sender_display_name", e.target.value)} /></Field>
            <Field label="Recipient email"><input className="input" value={f.recipient_email} onChange={(e) => set("recipient_email", e.target.value)} /></Field>
            <Field label="Reply-To"><input className="input" value={f.reply_to} onChange={(e) => set("reply_to", e.target.value)} /></Field>
            <Field label="Sender domain (optional, as reported)"><input className="input" value={f.sender_domain} onChange={(e) => set("sender_domain", e.target.value)} /></Field>
            <Field label="URLs (one per line)"><textarea className="input h-[38px] min-h-[38px] font-mono text-xs" rows={1} value={f.urls} onChange={(e) => set("urls", e.target.value)} /></Field>
          </div>
          <div className="mt-3"><Field label="Email body"><textarea className="input h-36 font-mono text-xs" value={f.body} onChange={(e) => set("body", e.target.value)} maxLength={20000} /></Field></div>
        </Card>
        <Card title="Authentication results" right={<span className="text-xs text-slate-500">Leave blank if not available — SentinelX will report authentication as unverified</span>}>
          <div className="grid gap-3 md:grid-cols-3">{(["spf", "dkim", "dmarc"] as const).map((k) => (
            <Field key={k} label={k.toUpperCase()}><select className="input" value={f[k]} onChange={(e) => set(k, e.target.value)}>{AUTH.map((a) => <option key={a} value={a}>{a || "not provided"}</option>)}</select></Field>))}</div>
        </Card>
        <Card title="Attachment metadata" right={<button type="button" className="btn-ghost" onClick={() => setAtts([...atts, { filename: "", size_bytes: "", mime_type: "", sha256: "", password_protected: false, contains_macros: false }])}><Plus className="h-3.5 w-3.5" />Add</button>}>
          {atts.length === 0 ? <p className="text-sm text-slate-500">No attachments. Only metadata is analysed; files are never opened.</p> : atts.map((a, i) => (
            <div key={i} className="mb-2 grid items-end gap-2 md:grid-cols-[2fr_1fr_1.5fr_2fr_auto_auto_auto]">
              {(["filename", "size_bytes", "mime_type", "sha256"] as const).map((k) => <input key={k} className="input" placeholder={k} value={a[k]} onChange={(e) => setAtts(atts.map((x, j) => j === i ? { ...x, [k]: e.target.value } : x))} />)}
              <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={a.password_protected} onChange={(e) => setAtts(atts.map((x, j) => j === i ? { ...x, password_protected: e.target.checked } : x))} />password</label>
              <label className="flex items-center gap-1 text-xs"><input type="checkbox" checked={a.contains_macros} onChange={(e) => setAtts(atts.map((x, j) => j === i ? { ...x, contains_macros: e.target.checked } : x))} />macros</label>
              <button type="button" className="btn-ghost" aria-label="Remove" onClick={() => setAtts(atts.filter((_, j) => j !== i))}><Trash2 className="h-3.5 w-3.5" /></button>
            </div>))}
        </Card>
        <ErrorBox error={err} />
        <div className="flex items-center gap-3"><button className="btn" disabled={busy}>{busy ? "Submitting…" : "Run investigation"}</button>
          <button type="button" className="btn-ghost" onClick={() => { setF(blank); setAtts([]); setIid(null); }}>Reset</button></div>
      </form>
      {iid && <Progress id={iid} startMsg={startMsg} notice={notice} />}
    </div>
  );
}

function Progress({ id, startMsg, notice }: { id: string; startMsg: string; notice: string | null }) {
  const { data } = useAsync(async () => ({ t: await api.traces(id), inv: await api.get(id) }), [id], 800, (d) => ["completed", "degraded", "failed"].includes(d.inv.status));
  const done = data && ["completed", "degraded", "failed"].includes(data.inv.status);
  return (
    <Card title="Investigation progress" right={data && <ModeBadge mode={data.inv.mode} />}>
      <p className="mb-3 text-xs text-slate-400">{startMsg}</p>
      {notice && <div className="mb-3 rounded-md border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-200">ⓘ {notice}</div>}
      <ol className="space-y-1.5 text-sm">
        {data?.t.traces.map((t) => (
          <li key={t.trace_id} className="flex items-start gap-2">
            <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${t.success ? "bg-emerald-400" : "bg-amber-400"}`} />
            <span className="text-slate-300"><OriginBadge by={t.initiated_by} /> <span className="text-slate-500">{t.agent}</span> · {t.tool_name ?? t.kind} <span className="text-slate-500">({fmtMs(t.duration_ms)})</span>
              <span className="block text-xs text-slate-500">{t.output_summary || t.error}</span></span>
          </li>))}
      </ol>
      {!done && <p className="mt-3 text-xs text-slate-500">Waiting for further events from the backend…</p>}
      {done && <div className="mt-4 flex items-center gap-3">
        {data.inv.status === "failed" ? <Badge cls="bg-red-500/15 text-red-300 border-red-500/30">failed: {data.inv.error}</Badge> : <Link className="btn" to={`/investigations/${id}`}>View results</Link>}
        <Link className="btn-ghost" to={`/investigations/${id}/trace`}>Execution trace</Link></div>}
    </Card>
  );
}
