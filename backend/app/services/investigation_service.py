"""Investigation lifecycle: create -> run (background) -> persist. Business logic lives here, not in routes."""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import database
from app.agents.orchestrator import Orchestrator, Outcome
from app.ai.anthropic_client import AnthropicLLM, LLMClient
from app.ai.schemas import AlertIn, TraceRecord
from app.config import Settings, get_settings
from app.models import AgentExecutionTrace, ApplicationMetrics, Investigation, InvestigationEvidence, SecurityAlert
from app.utils.logging import get_logger
from app.utils.security import defang_url, redact_email, sha256_hex

log = get_logger("investigations")

LLMFactory = Callable[[Settings], LLMClient | None]


def _default_llm_factory(settings: Settings) -> LLMClient | None:
    return AnthropicLLM(settings) if settings.llm_enabled else None


_llm_factory: LLMFactory = _default_llm_factory


def set_llm_factory(factory: LLMFactory | None) -> None:
    """Test hook / DI seam."""
    global _llm_factory
    _llm_factory = factory or _default_llm_factory


def get_llm(settings: Settings) -> LLMClient | None:
    return _llm_factory(settings)


@dataclass
class ModeDecision:
    use_llm: bool
    label: str                 # label used when deterministic
    requested: str
    fallback_reason: str | None = None


def resolve_mode(settings: Settings, requested: str) -> ModeDecision:
    """auto -> Claude when available, else deterministic demo. claude -> Claude or an explicit, labelled fallback.
    deterministic -> baseline playbook, never calls Claude."""
    llm = get_llm(settings)
    available = bool(llm and llm.available)
    if requested == "deterministic":
        return ModeDecision(False, "deterministic_baseline", requested)
    if available:
        return ModeDecision(True, "", requested)
    why = "ANTHROPIC_API_KEY is not configured." if not settings.llm_enabled else "Claude client could not be initialised."
    if requested == "claude":
        return ModeDecision(False, "deterministic_fallback", requested, f"Claude-assisted mode was requested but unavailable ({why}) Ran the deterministic playbook instead.")
    return ModeDecision(False, "deterministic_demo", requested, f"Claude is unavailable ({why}) Running the deterministic playbook; no LLM is used.")


def create_investigation(db: Session, alert: AlertIn, requested_mode: str = "auto", fallback_reason: str | None = None) -> Investigation:
    from app.tools.url_analysis import extract_urls_from_text
    domain = alert.sender_email.split("@")[-1].lower()
    urls = list(dict.fromkeys(list(alert.urls) + extract_urls_from_text(alert.body)))
    rec = SecurityAlert(
        id=uuid.uuid4().hex, alert_name=alert.alert_name, sender_redacted=redact_email(alert.sender_email), sender_domain=domain,
        recipient_domain=(alert.recipient_email.split("@")[-1].lower() if alert.recipient_email else None),
        subject=alert.subject[:300], body_sha256=sha256_hex(alert.body), body_length=len(alert.body),
        urls_defanged=[defang_url(u) for u in urls][:50],
        attachments=[a.model_dump(exclude_none=True) for a in alert.attachments],
        authentication=alert.authentication_results.model_dump() if alert.authentication_results else None,
        is_synthetic_demo=alert.is_synthetic_demo)
    inv = Investigation(id=uuid.uuid4().hex, alert_id=rec.id, status="queued", requested_mode=requested_mode, fallback_reason=(fallback_reason or None) and fallback_reason[:300])
    db.add_all([rec, inv])
    db.commit()
    return inv


def _persist_trace(rec: TraceRecord) -> None:
    with database.SessionLocal() as db:
        db.add(AgentExecutionTrace(**rec.model_dump()))
        db.commit()


def persist_outcome(db: Session, inv: Investigation, o: Outcome) -> None:
    r = o.report
    inv.status, inv.mode, inv.model = o.status, o.mode, o.model
    inv.verdict, inv.severity, inv.risk_score, inv.confidence = r["verdict"], r["severity"], r["risk_score"], r["confidence"]
    inv.summary, inv.report, inv.termination_reason = r["summary"], r, o.termination_reason
    inv.completed_at, inv.duration_ms = datetime.now(timezone.utc), o.latency_ms
    inv.input_tokens, inv.output_tokens, inv.cost_usd = o.input_tokens, o.output_tokens, o.cost_usd
    inv.iterations, inv.tool_calls, inv.tool_failures, inv.llm_calls, inv.retries = o.iterations, o.tool_calls, o.tool_failures, o.llm_calls, o.retries
    # evidence rows (deduplicated)
    seen = set()
    for sec in r["sections"].values():
        for tool in sec:
            for s in tool["indicators"]:
                k = (s["code"], s["evidence"])
                if k in seen:
                    continue
                seen.add(k)
                db.add(InvestigationEvidence(investigation_id=inv.id, code=s["code"], category=s["category"], description=s["description"],
                                             weight=s["weight"], source=s["source"], verified=s["verified"], evidence_ref=s["evidence"][:500]))
    for name, val in (("latency_ms", o.latency_ms), ("total_tokens", o.input_tokens + o.output_tokens), ("cost_usd", o.cost_usd),
                      ("tool_calls", o.tool_calls), ("tool_failures", o.tool_failures)):
        db.add(ApplicationMetrics(investigation_id=inv.id, name=name, value=float(val), mode=o.mode))
    db.commit()


async def run_investigation(investigation_id: str, alert: AlertIn, settings: Settings | None = None, requested_mode: str = "auto") -> None:
    """Runs in the background. Never raises: failures are recorded on the investigation."""
    settings = settings or get_settings()
    with database.SessionLocal() as db:
        inv = db.get(Investigation, investigation_id)
        if inv is None:
            return
        inv.status = "running"
        db.commit()
    try:
        decision = resolve_mode(settings, requested_mode)
        orch = Orchestrator(settings, llm=get_llm(settings) if decision.use_llm else None, on_trace=_persist_trace)
        outcome = await orch.investigate(alert, investigation_id=investigation_id, force_deterministic=not decision.use_llm,
                                         deterministic_label=decision.label or "deterministic_demo", requested_mode=requested_mode,
                                         fallback_reason=decision.fallback_reason)
        with database.SessionLocal() as db:
            inv = db.get(Investigation, investigation_id)
            persist_outcome(db, inv, outcome)
        log.info("investigation_done", extra={"investigation_id": investigation_id, "status": outcome.status, "mode": outcome.mode,
                                              "verdict": outcome.report["verdict"], "duration_ms": round(outcome.latency_ms, 1)})
    except Exception as exc:  # noqa: BLE001
        log.exception("investigation_failed", extra={"investigation_id": investigation_id})
        with database.SessionLocal() as db:
            inv = db.get(Investigation, investigation_id)
            if inv:
                inv.status, inv.error = "failed", f"{type(exc).__name__}"[:400]
                inv.completed_at = datetime.now(timezone.utc)
                db.commit()


def list_investigations(db: Session, q: str | None, verdict: str | None, severity: str | None, status: str | None,
                        date_from: datetime | None, date_to: datetime | None, limit: int, offset: int) -> tuple[int, list[Investigation]]:
    from sqlalchemy import func, or_
    stmt = select(Investigation).join(SecurityAlert)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(func.lower(SecurityAlert.alert_name).like(like), func.lower(SecurityAlert.sender_domain).like(like),
                              func.lower(SecurityAlert.subject).like(like), Investigation.id.like(f"{q}%")))
    if verdict:
        stmt = stmt.where(Investigation.verdict == verdict)
    if severity:
        stmt = stmt.where(Investigation.severity == severity)
    if status:
        stmt = stmt.where(Investigation.status == status)
    if date_from:
        stmt = stmt.where(Investigation.created_at >= date_from)
    if date_to:
        stmt = stmt.where(Investigation.created_at <= date_to)
    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = db.scalars(stmt.order_by(Investigation.created_at.desc()).limit(limit).offset(offset)).all()
    return total, list(rows)
