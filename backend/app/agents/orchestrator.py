"""Orchestrator agent.

Agentic mode      : bounded Claude native tool-use loop. Claude chooses tools; every tool event is tagged initiated_by="claude".
Deterministic mode: fixed playbook, no LLM. Tool events are tagged initiated_by="deterministic_playbook".
Failures          : if Claude becomes unavailable the remaining checks are completed by the deterministic playbook and the
                    run is labelled degraded; the mode label never claims more Claude involvement than actually happened.
"""
from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from app.agents.registry import build_agents, build_registry
from app.agents.risk_agent import template_summary
from app.ai import prompts
from app.ai.anthropic_client import LLMClient, LLMError, estimate_cost
from app.ai.schemas import AlertIn, Signal, ToolResult, TraceRecord
from app.ai.tool_registry import InvestigationContext, ToolRegistry, ToolValidationError, llm_view
from app.config import Settings
from app.tools.report_notes import dedupe_indicators, limits_of_result, source_label
from app.tools.risk_scoring import recommended_actions
from app.utils.logging import get_logger
from app.utils.security import detect_prompt_injection, redact_args, sanitize_llm_text

log = get_logger("orchestrator")
ORCH = "OrchestratorAgent"
MAX_TOOLS_PER_TURN = 8
TraceCallback = Callable[[TraceRecord], Awaitable[None] | None]
LLM_FAILURES = ("llm_unavailable", "llm_timeout", "invalid_llm_response")


@dataclass
class Outcome:
    investigation_id: str
    mode: str                     # agentic_llm | deterministic_demo | deterministic_baseline | deterministic_fallback
    model: str | None
    status: str                   # completed | degraded
    termination_reason: str
    report: dict
    traces: list[TraceRecord]
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_ms: float = 0.0
    iterations: int = 0
    tool_calls: int = 0
    tool_failures: int = 0
    llm_calls: int = 0
    retries: int = 0
    requested_mode: str | None = None
    fallback_reason: str | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _sha(x: Any) -> str:
    return hashlib.sha256(json.dumps(x, sort_keys=True, default=str).encode()).hexdigest()[:16]


class Orchestrator:
    def __init__(self, settings: Settings, llm: LLMClient | None = None, registry: ToolRegistry | None = None, on_trace: TraceCallback | None = None):
        self.settings, self.llm = settings, llm
        self.registry = registry or build_registry()
        self.on_trace = on_trace

    async def investigate(self, alert: AlertIn, investigation_id: str | None = None, force_deterministic: bool = False,
                          deterministic_label: str = "deterministic_demo", requested_mode: str | None = None,
                          fallback_reason: str | None = None) -> Outcome:
        iid = investigation_id or uuid.uuid4().hex
        ctx = InvestigationContext(alert=alert, settings=self.settings, investigation_id=iid)
        run = _Run(self, ctx)
        use_llm = bool(self.llm and self.llm.available) and not force_deterministic
        t0 = time.perf_counter()
        try:
            await run.integration_notice()
            if use_llm:
                await run.agentic()
            else:
                await run.deterministic()
        except Exception as exc:  # last-resort guard: an investigation must always yield a report
            log.exception("investigation_crashed", extra={"investigation_id": iid})
            run.termination = f"internal_error:{type(exc).__name__}"
        run.out.latency_ms = (time.perf_counter() - t0) * 1000
        run.out.requested_mode, run.out.fallback_reason = requested_mode, fallback_reason
        return run.finalize(attempted_llm=use_llm, deterministic_label=deterministic_label)


class _Run:
    def __init__(self, orch: Orchestrator, ctx: InvestigationContext):
        self.o, self.ctx, self.s = orch, ctx, orch.settings
        self.traces: list[TraceRecord] = []
        self.step = 0
        self.termination = "completed"
        self.out = Outcome(ctx.investigation_id, "", None, "completed", "", {}, self.traces)
        self.coverage_gate_used = False
        self.fell_back = False

    # ------------------------------------------------------------------ tracing
    async def _emit(self, **kw: Any) -> TraceRecord:
        self.step += 1
        now = _now()
        rec = TraceRecord(trace_id=uuid.uuid4().hex, investigation_id=self.ctx.investigation_id, step=self.step,
                          started_at=kw.pop("started_at", now), ended_at=kw.pop("ended_at", now), duration_ms=kw.pop("duration_ms", 0.0), **kw)
        self.traces.append(rec)
        log.info("trace", extra={"investigation_id": rec.investigation_id, "trace_id": rec.trace_id, "agent": rec.agent, "kind": rec.kind,
                                 "tool": rec.tool_name, "initiated_by": rec.initiated_by, "duration_ms": round(rec.duration_ms, 1),
                                 "success": rec.success, "input_tokens": rec.input_tokens, "output_tokens": rec.output_tokens})
        if self.o.on_trace:
            try:
                r = self.o.on_trace(rec)
                if inspect.isawaitable(r):
                    await r
            except Exception:  # persistence problems must not kill the investigation
                log.exception("trace_callback_failed")
        return rec

    async def _guard(self, summary: str, code: str, success: bool = False, tool: str | None = None, args: dict | None = None,
                     detail: str | None = None, **kw: Any) -> None:
        """Guardrail event. `error` always holds the stable machine-readable code; human detail goes in output_summary.
        Everything is passed in BEFORE emitting so the persisted trace equals the in-memory one."""
        await self._emit(agent=ORCH, kind="guard", tool_name=tool, arguments=args or {}, success=success,
                         output_summary=summary + (f": {detail[:300]}" if detail else ""), error=code, initiated_by="guardrail", **kw)

    async def integration_notice(self) -> None:
        """Make unavailable / non-live integrations explicit in every trace."""
        vt = "enabled" if self.s.virustotal_enabled else "NOT configured (disabled)"
        await self._guard(f"Integrations: VirusTotal {vt}. Threat intelligence is a local SYNTHETIC dataset; reputation provider is a MOCK. "
                          "No live threat data is used unless an external provider is enabled.", "integration_status", success=True)

    # ------------------------------------------------------------------ tool execution
    def _key(self, name: str, args: Any) -> str:
        key = name + json.dumps(args.model_dump(), sort_keys=True, default=str)
        return key + (f"@{self.ctx.state_version()}" if name == "calculate_risk_score" else "")

    async def run_tool(self, name: str, raw_args: Any, initiated_by: str) -> tuple[str, bool]:
        """Validate -> dedupe -> execute (timeout, bounded retry) -> trace. Returns (content_for_llm, is_error)."""
        started, t0 = _now(), time.perf_counter()
        safe_args = redact_args(raw_args) if isinstance(raw_args, dict) else {"_invalid": True}
        dur = lambda: (time.perf_counter() - t0) * 1000  # noqa: E731
        try:
            spec, args = self.o.registry.validate(name, raw_args)
        except ToolValidationError as exc:
            self.out.tool_calls += 1
            self.out.tool_failures += 1
            await self._guard("Malformed/invalid tool call rejected by validation", "malformed_tool_call", tool=str(name)[:60], args=safe_args,
                              detail=str(exc), started_at=started, ended_at=_now(), duration_ms=dur())
            return json.dumps({"error": str(exc)[:400]}), True
        agent = spec.agent
        key = self._key(name, args)
        if key in self.ctx.executed:
            self.out.tool_calls += 1
            await self._guard("Duplicate tool call prevented (identical call already executed on identical evidence); recorded, not re-run",
                              "duplicate_call", tool=name, args=safe_args, started_at=started, ended_at=_now(), duration_ms=dur())
            return json.dumps({"error": "duplicate call: this exact tool call was already executed; reuse the earlier result"}), True

        if name == "generate_investigation_report" and not self.coverage_gate_used and self.ctx.unexamined():
            self.coverage_gate_used = True
            pending = self.ctx.unexamined()
            await self._guard("Coverage gate: report refused, evidence unexamined", "coverage_gate", tool=name, args=safe_args,
                              detail="; ".join(pending), started_at=started, ended_at=_now(), duration_ms=dur())
            return json.dumps({"error": prompts.coverage_nudge(pending)}), True

        self.out.tool_calls += 1
        result: ToolResult | None = None
        retries, err, rejected = 0, None, False
        while True:
            try:
                result = await asyncio.wait_for(asyncio.to_thread(spec.handler, self.ctx, args), timeout=self.s.tool_timeout_seconds)
                break
            except ToolValidationError as exc:           # semantic validation (e.g. indicator not in this alert)
                err, rejected = str(exc)[:400], True
                break
            except (asyncio.TimeoutError, Exception) as exc:  # noqa: BLE001
                err = f"{type(exc).__name__}: {str(exc)[:200]}" if not isinstance(exc, asyncio.TimeoutError) else "tool_timeout"
                if retries < 1:
                    retries += 1
                    await asyncio.sleep(0.2 * (2 ** retries))
                    continue
                break
        if result is None and rejected:
            self.out.tool_failures += 1
            await self._guard("Rejected: argument is not bound to this alert", "unbound_argument", tool=name, args=safe_args,
                              detail=err, started_at=started, ended_at=_now(), duration_ms=dur())
            return json.dumps({"error": err}), True
        if result is None:
            self.out.tool_failures += 1
            self.ctx.unavailable.append(f"{name} unavailable: {err}")
            await self._emit(agent=agent, kind="tool_call", tool_name=name, arguments=safe_args, started_at=started, ended_at=_now(), duration_ms=dur(),
                             success=False, output_summary="Tool failed" + (" (timeout)" if err == "tool_timeout" else ""), error=err, retry_count=retries,
                             initiated_by=initiated_by)  # type: ignore[arg-type]
            return json.dumps({"error": err}), True

        self.ctx.executed.add(key)
        if name in ("calculate_risk_score", "generate_investigation_report"):
            self.ctx.results.append(result)
        else:
            self.ctx.add(result)
        self.ctx.timeline.append({"step": self.step + 1, "agent": agent, "tool": name, "summary": result.summary, "initiated_by": initiated_by,
                                  "signals": [s.code for s in result.signals], "at": _now().isoformat()})
        await self._emit(agent=agent, kind="tool_call", tool_name=name, arguments=safe_args, started_at=started, ended_at=_now(), duration_ms=dur(),
                         success=result.ok, output_summary=result.summary[:500], retry_count=retries, error=result.error,
                         initiated_by=initiated_by)  # type: ignore[arg-type]
        if not result.ok:
            self.out.tool_failures += 1
        return llm_view(result), not result.ok

    # ------------------------------------------------------------------ deterministic playbook
    async def _playbook(self, skip_done: bool) -> None:
        async def call(name: str, args: dict) -> None:
            if skip_done:
                try:
                    _, a = self.o.registry.validate(name, args)
                    if self._key(name, a) in self.ctx.executed:
                        return
                except ToolValidationError:
                    pass
            await self.run_tool(name, args, "deterministic_playbook")
        agents = {a.name: a for a in build_agents()}
        for n in ("EmailAnalysisAgent", "UrlDomainIntelligenceAgent", "ThreatIntelligenceAgent", "RiskAssessmentAgent"):
            await agents[n].run_playbook(self.ctx, call)

    async def deterministic(self) -> None:
        await self._emit(agent=ORCH, kind="orchestrator_decision", initiated_by="deterministic_playbook",
                         output_summary="Deterministic mode: fixed rule-based playbook runs every applicable tool in a set order. No LLM is used in this investigation.")
        await self._playbook(skip_done=False)
        self.out.iterations = 1

    # ------------------------------------------------------------------ agentic mode
    async def _prescan_injection(self) -> None:
        a = self.ctx.alert
        hits = detect_prompt_injection(f"{a.subject}\n{a.body}")
        if not hits:
            return
        self.ctx.signals.append(Signal(code="prompt_injection_attempt", category="content_safety", weight=15, verified=True, evidence="; ".join(hits[:2]),
                                       description="Message contains text addressed to an AI/analyst (prompt-injection attempt); ignored as data"))
        await self._guard(f"Pre-LLM scan: {len(hits)} prompt-injection pattern(s) found; treated as evidence, not instructions", "prompt_injection_detected")

    async def agentic(self) -> None:
        llm = self.o.llm
        assert llm is not None
        await self._prescan_injection()
        user_msg = prompts.build_user_message(self.ctx.alert)
        messages: list[dict] = [{"role": "user", "content": user_msg}]
        tools = self.o.registry.anthropic_tools()
        sys_sha = hashlib.sha256(prompts.SYSTEM_PROMPT.encode()).hexdigest()[:16]
        t_start, tokens, nudged = time.monotonic(), 0, False
        self.out.model = llm.model
        self.termination = "max_iterations"
        for it in range(self.s.max_iterations):
            self.out.iterations = it + 1
            if time.monotonic() - t_start > self.s.max_execution_seconds:
                self.termination = "max_execution_time"
                break
            if tokens >= self.s.max_token_budget:
                self.termination = "token_budget_exhausted"
                break
            remaining = max(1.0, self.s.max_execution_seconds - (time.monotonic() - t_start))
            started = _now()
            # LLM request event: metadata + hashes only. Prompt text / email content are NEVER stored in traces.
            req_meta = {"request": {"messages": len(messages), "tools_offered": len(tools), "system_prompt_sha256": sys_sha,
                                    "evidence_sha256": hashlib.sha256(user_msg.encode()).hexdigest()[:16], "max_tokens": self.s.llm_max_output_tokens,
                                    "content_stored": False}}
            try:
                resp = await asyncio.wait_for(llm.create(prompts.SYSTEM_PROMPT, messages, tools, self.s.llm_max_output_tokens), timeout=remaining + 1)
            except (LLMError, asyncio.TimeoutError) as exc:
                self.termination = "llm_unavailable" if isinstance(exc, LLMError) else "llm_timeout"
                await self._emit(agent=ORCH, kind="llm_call", arguments=req_meta, started_at=started, ended_at=_now(),
                                 duration_ms=(_now() - started).total_seconds() * 1000, success=False, model=llm.model, initiated_by="claude",
                                 error=(str(exc)[:200] or type(exc).__name__), output_summary="LLM call failed after bounded retries")
                break
            cost = estimate_cost(self.s, resp.input_tokens, resp.output_tokens)
            tokens += resp.input_tokens + resp.output_tokens
            o = self.out
            o.input_tokens += resp.input_tokens
            o.output_tokens += resp.output_tokens
            o.cost_usd += cost
            o.llm_calls += 1
            o.retries += resp.retries
            blocks = [b for b in resp.content if isinstance(b, dict)]
            tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
            texts = [b.get("text", "") for b in blocks if b.get("type") == "text"]
            await self._emit(agent=ORCH, kind="llm_call", arguments=req_meta, started_at=started, ended_at=_now(), duration_ms=resp.latency_ms, model=resp.model,
                             input_tokens=resp.input_tokens, output_tokens=resp.output_tokens, cost_usd=cost, retry_count=resp.retries, initiated_by="claude",
                             output_summary=f"response: stop_reason={resp.stop_reason}; tool_use blocks={[b.get('name') for b in tool_uses]}; text blocks={len(texts)}")
            if any(t.strip() for t in texts):
                await self._emit(agent=ORCH, kind="orchestrator_decision", model=resp.model, initiated_by="claude",
                                 output_summary=sanitize_llm_text(" ".join(texts), 600))
            if not blocks:
                self.termination = "invalid_llm_response"
                await self._guard("Incomplete/empty model response", "invalid_llm_response")
                break
            messages.append({"role": "assistant", "content": blocks})

            if not tool_uses:
                if self.ctx.llm_report:
                    self.termination = "report_generated"
                    break
                if not nudged:
                    nudged = True
                    pending = self.ctx.unexamined()
                    msg = prompts.coverage_nudge(pending) if pending else "Finish by calling calculate_risk_score and then generate_investigation_report."
                    await self._guard("Model ended without a report; nudged once", "no_report")
                    messages.append({"role": "user", "content": msg})
                    continue
                self.termination = "model_ended_without_report"
                break

            results_blocks: list[dict] = []
            for i, tu in enumerate(tool_uses):
                tu_id = tu.get("id") or f"missing_{uuid.uuid4().hex[:8]}"
                if i >= MAX_TOOLS_PER_TURN:
                    await self._guard(f"Tool call skipped: more than {MAX_TOOLS_PER_TURN} calls in one turn", "too_many_tool_calls", tool=str(tu.get("name"))[:60])
                    results_blocks.append({"type": "tool_result", "tool_use_id": tu_id, "is_error": True,
                                           "content": json.dumps({"error": f"too many tool calls in one turn (max {MAX_TOOLS_PER_TURN})"})})
                    continue
                content, is_err = await self.run_tool(str(tu.get("name", "")), tu.get("input"), "claude")
                results_blocks.append({"type": "tool_result", "tool_use_id": tu_id, "content": content, **({"is_error": True} if is_err else {})})
                if self.ctx.llm_report:
                    break
            if self.ctx.llm_report:
                self.termination = "report_generated"
                break
            answered = {b["tool_use_id"] for b in results_blocks}
            for tu in tool_uses:
                tid = tu.get("id")
                if tid and tid not in answered:
                    results_blocks.append({"type": "tool_result", "tool_use_id": tid, "is_error": True, "content": json.dumps({"error": "skipped"})})
            messages.append({"role": "user", "content": results_blocks})

        # explicit stop events
        stop_msgs = {"max_iterations": f"Stopped: iteration limit ({self.s.max_iterations}) reached", "max_execution_time": f"Stopped: time limit ({self.s.max_execution_seconds}s) reached",
                     "token_budget_exhausted": f"Stopped: token budget ({self.s.max_token_budget}) exhausted"}
        if self.termination in stop_msgs:
            await self._guard(stop_msgs[self.termination] + "; remaining checks are declared as not examined", self.termination)
        if self.termination in LLM_FAILURES:
            self.fell_back = True
            await self._guard("Fallback: Claude unavailable mid-investigation; remaining checks completed by the deterministic playbook (marked degraded)", "fallback_to_deterministic")
            await self._playbook(skip_done=True)

    # ------------------------------------------------------------------ finalize
    def finalize(self, attempted_llm: bool, deterministic_label: str) -> Outcome:
        ctx, out = self.ctx, self.out
        if ctx.assessment is None or ctx.assessed_at_signal_count != len(ctx.signals):
            ctx.compute_assessment()
        a = ctx.assessment
        assert a is not None
        llm_used = attempted_llm and out.llm_calls > 0
        mode = "agentic_llm" if llm_used else ("deterministic_fallback" if attempted_llm else deterministic_label)
        if not llm_used:
            out.model = None
        llm_rep = ctx.llm_report if llm_used else None
        degraded = attempted_llm and (llm_rep is None or self.fell_back)
        reason = self.termination if attempted_llm else ("completed" if not self.termination.startswith("internal") else self.termination)
        out.mode, out.status = mode, ("degraded" if degraded or reason.startswith("internal") else "completed")
        out.termination_reason = reason

        def tool_data(*names: str) -> list[dict]:
            return [{"tool": r.tool, "summary": r.summary, "ok": r.ok, "data": r.data, "unavailable": r.unavailable,
                     "indicators": [{**s.model_dump(), "source_label": source_label(s)} for s in r.signals]}
                    for r in ctx.results if r.tool in names]

        def deduped(*names: str) -> list[dict]:
            secs = tool_data(*names)
            for sec, kept in zip(secs, dedupe_indicators([s["indicators"] for s in secs])):
                sec["indicators"] = kept
            return secs

        notes = ["Threat intelligence is a local SYNTHETIC dataset and the reputation provider is a MOCK; neither is live or real-world data."]
        if mode != "agentic_llm":
            notes.append("Claude was NOT used for this investigation.")
        if out.fallback_reason:
            notes.append(f"Requested mode could not be honoured: {out.fallback_reason}")
        if self.fell_back:
            notes.append("Claude became unavailable mid-run; remaining checks were completed by the deterministic playbook.")
        if attempted_llm and llm_rep is None and not self.fell_back and llm_used:
            notes.append("Claude did not produce a report narrative; a deterministic summary is shown.")
        if not ctx.settings.virustotal_enabled:
            notes.append("External provider (VirusTotal) not configured: no live external intelligence was consulted.")

        label_unavail = [{"label": "unavailable/unverified", "detail": u} for u in ctx.unavailable]
        report = {
            "verdict": a.verdict, "risk_score": a.risk_score, "severity": a.severity, "confidence": a.confidence, "confidence_basis": a.confidence_basis,
            "mode": mode, "model": out.model, "requested_mode": out.requested_mode, "fallback_reason": out.fallback_reason, "llm_used": llm_used,
            "is_synthetic_demo": ctx.alert.is_synthetic_demo,
            "summary": sanitize_llm_text(llm_rep["summary"]) if llm_rep else template_summary(ctx),
            "summary_source": "llm" if llm_rep else "deterministic_template",
            "llm_assessment": llm_rep,
            "supporting_evidence": a.supporting, "contradicting_evidence": a.contradicting,
            "missing_information": a.missing, "unavailable_checks": ctx.unavailable, "unavailable_checks_labeled": label_unavail,
            "recommended_actions": recommended_actions(a.verdict, a.signals),
            "does_not_prove": limits_of_result(a, bool(ctx.known_urls), bool(ctx.alert.attachments), llm_rep is not None),
            "scoring_notes": a.notes,
            "risk_breakdown": a.breakdown, "evidence_coverage": a.coverage,
            "sections": {
                "email_analysis": tool_data("analyze_email_headers", "analyze_authentication_results"),
                "url_analysis": tool_data("analyze_url_structure"),
                "domain_intelligence": tool_data("detect_lookalike_domain", "lookup_domain_reputation"),
                "threat_indicators": deduped("check_local_threat_intelligence"),
                "attachments": tool_data("inspect_attachment_metadata"),
            },
            "evidence_timeline": ctx.timeline, "termination_reason": reason, "status": out.status, "notes": notes,
        }
        out.report = report
        out.cost_usd = round(out.cost_usd, 6)
        return out
