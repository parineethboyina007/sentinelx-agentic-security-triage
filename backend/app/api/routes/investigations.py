from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Investigation
from app.schemas import InvestigationDetail, InvestigationList, InvestigationSummary, TraceOut, TraceResponse
from app.services import investigation_service as svc

router = APIRouter(prefix="/investigations", tags=["investigations"])


def _summary(i: Investigation) -> dict:
    a = i.alert
    return dict(id=i.id, alert_name=a.alert_name, sender_domain=a.sender_domain, subject=a.subject, status=i.status, mode=i.mode, model=i.model,
                verdict=i.verdict, severity=i.severity, risk_score=i.risk_score, confidence=i.confidence, is_synthetic_demo=a.is_synthetic_demo,
                created_at=i.created_at, completed_at=i.completed_at, duration_ms=i.duration_ms, cost_usd=i.cost_usd,
                requested_mode=i.requested_mode, fallback_reason=i.fallback_reason)


@router.get("", response_model=InvestigationList)
def list_(q: str | None = Query(None, max_length=100), verdict: str | None = None, severity: str | None = None, status: str | None = None,
          date_from: datetime | None = None, date_to: datetime | None = None, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
          db: Session = Depends(get_db)):
    total, rows = svc.list_investigations(db, q, verdict, severity, status, date_from, date_to, limit, offset)
    return InvestigationList(total=total, items=[InvestigationSummary(**_summary(r)) for r in rows])


def _get(db: Session, iid: str) -> Investigation:
    inv = db.get(Investigation, iid)
    if inv is None:
        raise HTTPException(404, "Investigation not found")
    return inv


@router.get("/{iid}", response_model=InvestigationDetail)
def detail(iid: str, db: Session = Depends(get_db)):
    i = _get(db, iid)
    a = i.alert
    alert = {"alert_name": a.alert_name, "sender": a.sender_redacted, "sender_domain": a.sender_domain, "recipient_domain": a.recipient_domain,
             "subject": a.subject, "body_sha256": a.body_sha256, "body_length": a.body_length, "urls": a.urls_defanged,
             "attachments": a.attachments, "authentication": a.authentication, "raw_body_stored": False}
    evidence = [dict(code=e.code, category=e.category, description=e.description, weight=e.weight, source=e.source, verified=e.verified, evidence=e.evidence_ref)
                for e in i.evidence]
    return InvestigationDetail(**_summary(i), summary=i.summary, report=i.report, termination_reason=i.termination_reason, error=i.error,
                               input_tokens=i.input_tokens, output_tokens=i.output_tokens, iterations=i.iterations, tool_calls=i.tool_calls,
                               tool_failures=i.tool_failures, llm_calls=i.llm_calls, retries=i.retries, alert=alert, evidence=evidence)


@router.get("/{iid}/traces", response_model=TraceResponse)
def traces(iid: str, db: Session = Depends(get_db)):
    i = _get(db, iid)
    tr = list(i.traces)
    return TraceResponse(investigation_id=i.id, status=i.status, mode=i.mode, traces=[TraceOut.model_validate(t) for t in tr],
                         totals={"steps": len(tr), "llm_calls": sum(1 for t in tr if t.kind == "llm_call"), "tool_calls": sum(1 for t in tr if t.kind == "tool_call"),
                                 "guards": sum(1 for t in tr if t.kind == "guard"), "failures": sum(1 for t in tr if not t.success and t.kind != "guard"),
                                 "claude_initiated": sum(1 for t in tr if t.initiated_by == "claude"),
                                 "playbook_initiated": sum(1 for t in tr if t.initiated_by == "deterministic_playbook"),
                                 "input_tokens": sum(t.input_tokens for t in tr), "output_tokens": sum(t.output_tokens for t in tr),
                                 "cost_usd": round(sum(t.cost_usd for t in tr), 6), "retries": sum(t.retry_count for t in tr)})
