import { useState } from "react";
import { api } from "../api";
import type { Status } from "../types";
import { Badge, useAsync } from "./ui";

const DOT: Record<string, string> = { connected: "bg-emerald-400", configured_unverified: "bg-sky-400", error: "bg-amber-400", not_configured: "bg-slate-500" };

/** Unobtrusive Claude/integration status. Shows only safe metadata (never keys, prompts or email content). */
export default function StatusIndicator() {
  const [tick, setTick] = useState(0);
  const [busy, setBusy] = useState(false);
  const [verified, setVerified] = useState<Status | null>(null);
  const { data, error } = useAsync(() => api.status(), [tick], 15000);
  const st = verified ?? data;
  if (error) return <Badge cls="bg-red-500/15 text-red-300 border-red-500/30">backend unreachable</Badge>;
  if (!st) return <span className="text-slate-500">…</span>;
  const c = st.claude;
  const verify = async () => { setBusy(true); try { setVerified(await api.verifyStatus()); setTick((t) => t + 1); } finally { setBusy(false); } };
  return (
    <details className="group text-xs text-slate-400">
      <summary className="flex cursor-pointer list-none items-center gap-2 text-slate-300" data-testid="claude-status">
        <span className={`h-2 w-2 rounded-full ${DOT[c.state]}`} />{c.label}
      </summary>
      <div className="mt-2 space-y-1.5 rounded-md border border-ink-700 bg-ink-800/70 p-2.5">
        {c.model && <div>Model: <span className="text-slate-200">{c.model}</span></div>}
        <div>Mode available: {st.available_modes.includes("claude_assisted") ? "Claude-assisted + deterministic" : "deterministic only"}</div>
        <div>VirusTotal: {st.integrations.virustotal.configured ? "configured" : "not configured"}</div>
        <div>Threat intel: local <b>synthetic</b> dataset</div>
        <div>Reputation: <b>mock</b> provider</div>
        <div>Limits: {st.limits.max_iterations} iterations · {st.limits.max_execution_seconds}s · {st.limits.max_token_budget} tokens</div>
        {c.problems.map((p, i) => <div key={i} className="text-amber-300">⚠ {p}</div>)}
        {!c.configured && <div className="text-slate-500">Set ANTHROPIC_API_KEY in backend/.env and restart the backend to enable Claude-assisted mode.</div>}
        {c.configured && <button className="btn-ghost mt-1 px-2 py-1 text-xs" disabled={busy} onClick={verify}>{busy ? "Verifying…" : "Verify connection (1 tiny API call)"}</button>}
        {st.verify?.attempted && <div className={st.verify.ok ? "text-emerald-300" : "text-amber-300"}>{st.verify.ok ? `Verified (${st.verify.input_tokens}+${st.verify.output_tokens} tokens)` : `Verification failed: ${st.verify.error}`}</div>}
      </div>
    </details>
  );
}
