from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import EvaluationRun, Investigation


def percentile(values: list[float], p: float) -> float | None:
    if not values:
        return None
    s = sorted(values)
    k = (len(s) - 1) * p / 100
    f, c = int(k), min(int(k) + 1, len(s) - 1)
    return round(s[f] + (s[c] - s[f]) * (k - f), 2)


def _avg(xs: list[float]) -> float | None:
    return round(sum(xs) / len(xs), 2) if xs else None


def latest_eval(db: Session, config: str | None = None) -> EvaluationRun | None:
    stmt = select(EvaluationRun).where(EvaluationRun.status == "completed")
    if config:
        stmt = stmt.where(EvaluationRun.config == config)
    return db.scalars(stmt.order_by(EvaluationRun.created_at.desc()).limit(1)).first()


def dashboard_stats(db: Session) -> dict:
    invs = list(db.scalars(select(Investigation).order_by(Investigation.created_at.desc())).all())
    done = [i for i in invs if i.status in ("completed", "degraded")]
    verdicts = Counter(i.verdict for i in done)
    sev = Counter(i.severity for i in done)
    now = datetime.now(timezone.utc)
    days = [(now - timedelta(days=d)).date() for d in range(13, -1, -1)]
    trend: dict = {d: Counter() for d in days}
    for i in invs:
        d = i.created_at.astimezone(timezone.utc).date() if i.created_at.tzinfo else i.created_at.date()
        if d in trend:
            trend[d]["total"] += 1
            if i.verdict:
                trend[d][i.verdict] += 1
    ev = latest_eval(db)
    ev_out = None
    if ev:
        m = ev.metrics or {}
        ev_out = {"config": ev.config, "precision": m.get("precision"), "recall": m.get("recall"), "f1": m.get("f1"), "accuracy": m.get("accuracy"),
                  "dataset_size": ev.dataset_size, "dataset": ev.dataset_name, "run_at": ev.created_at.isoformat()}
    return {
        "total_investigations": len(invs),
        "completed": len(done),
        "in_progress": sum(1 for i in invs if i.status in ("queued", "running")),
        "failed": sum(1 for i in invs if i.status == "failed"),
        "malicious": verdicts.get("malicious", 0), "suspicious": verdicts.get("suspicious", 0),
        "benign": verdicts.get("benign", 0), "insufficient_evidence": verdicts.get("insufficient_evidence", 0),
        "avg_latency_ms": _avg([i.duration_ms for i in done if i.duration_ms is not None]),
        "avg_risk_score": _avg([float(i.risk_score) for i in done if i.risk_score is not None]),
        "mode_counts": dict(Counter(i.mode for i in invs if i.mode)),
        "fallbacks": sum(1 for i in invs if i.fallback_reason),
        "severity_distribution": {k: sev.get(k, 0) for k in ("Critical", "High", "Medium", "Low", "Informational")},
        "trend": [{"date": d.isoformat(), "total": trend[d]["total"], "malicious": trend[d]["malicious"], "suspicious": trend[d]["suspicious"],
                   "benign": trend[d]["benign"], "insufficient_evidence": trend[d]["insufficient_evidence"]} for d in days],
        "recent": [{"id": i.id, "alert_name": i.alert.alert_name, "verdict": i.verdict, "severity": i.severity, "risk_score": i.risk_score,
                    "status": i.status, "mode": i.mode, "created_at": i.created_at.isoformat()} for i in invs[:8]],
        "latest_evaluation": ev_out,
    }


def operational_metrics(db: Session) -> dict:
    invs = list(db.scalars(select(Investigation)).all())
    by_mode: dict[str, list[Investigation]] = defaultdict(list)
    for i in invs:
        if i.mode:
            by_mode[i.mode].append(i)

    def summarize(rows: list[Investigation]) -> dict:
        done = [r for r in rows if r.status in ("completed", "degraded")]
        lat = [r.duration_ms for r in done if r.duration_ms is not None]
        tool_calls = sum(r.tool_calls for r in done)
        fails = sum(r.tool_failures for r in done)
        return {
            "investigations": len(rows),
            "completion_rate": round(sum(1 for r in rows if r.status == "completed") / len(rows), 4) if rows else None,
            "degraded": sum(1 for r in rows if r.status == "degraded"), "failed": sum(1 for r in rows if r.status == "failed"),
            "latency_ms": {"avg": _avg(lat), "p50": percentile(lat, 50), "p95": percentile(lat, 95)},
            "tokens": {"input": sum(r.input_tokens for r in done), "output": sum(r.output_tokens for r in done),
                       "avg_total": _avg([float(r.input_tokens + r.output_tokens) for r in done])},
            "estimated_cost_usd": round(sum(r.cost_usd for r in done), 4),
            "tool_calls": tool_calls, "tool_failures": fails,
            "tool_call_success_rate": round(1 - fails / tool_calls, 4) if tool_calls else None,
            "llm_calls": sum(r.llm_calls for r in done), "llm_retries": sum(r.retries for r in done),
            "avg_iterations": _avg([float(r.iterations) for r in done]),
        }
    return {"overall": summarize(invs), "by_mode": {m: summarize(r) for m, r in by_mode.items()},
            "notes": ["Cost is an ESTIMATE from configured per-token prices; deterministic runs use no tokens.",
                      "All values are computed from stored investigations; nothing is hardcoded."]}
