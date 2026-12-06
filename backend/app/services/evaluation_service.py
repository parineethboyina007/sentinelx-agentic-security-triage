"""Reproducible evaluation: identical labelled data through (1) deterministic baseline and (2) agentic Claude.

Positive class = "threat". A prediction is positive when the verdict is malicious or suspicious.
`insufficient_evidence` and `benign` are negative predictions; abstentions are reported separately so
they can't hide inside accuracy. Ground truth is binary (malicious | benign) with a scenario category.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import database
from app.agents.orchestrator import Orchestrator, Outcome
from app.ai.schemas import AlertIn
from app.config import Settings, get_settings
from app.models import EvaluationRun
from app.services.investigation_service import get_llm
from app.services.metrics_service import percentile
from app.utils.logging import get_logger

log = get_logger("evaluation")
DATASETS = {"primary": "evaluation_dataset.json", "holdout": "evaluation_holdout.json"}
CONFIGS = ("deterministic_baseline", "agentic_llm")


def load_dataset(settings: Settings, which: str = "primary") -> dict:
    if which not in DATASETS:
        raise ValueError(f"unknown dataset '{which}'")
    with open(Path(settings.datasets_dir) / DATASETS[which], encoding="utf-8") as f:
        return json.load(f)


def _positive(verdict: str) -> bool:
    return verdict in ("malicious", "suspicious")


def compute_metrics(items: list[dict], outcomes: list[Outcome | None]) -> dict:
    tp = fp = tn = fn = 0
    cats: dict[str, dict] = {}
    verdicts: dict[str, int] = {}
    rows = []
    coverage_ratios: list[float] = []
    for it, out in zip(items, outcomes):
        if out is None:
            continue
        pred = out.report["verdict"]
        verdicts[pred] = verdicts.get(pred, 0) + 1
        truth_pos = it["label"] == "malicious"
        pred_pos = _positive(pred)
        tp += truth_pos and pred_pos
        fp += (not truth_pos) and pred_pos
        tn += (not truth_pos) and (not pred_pos)
        fn += truth_pos and (not pred_pos)
        ok = truth_pos == pred_pos
        c = cats.setdefault(it["category"], {"n": 0, "correct": 0})
        c["n"] += 1
        c["correct"] += ok
        cov = [v for v in out.report["evidence_coverage"].values() if v is not None]
        coverage_ratios.append(sum(1 for v in cov if v) / len(cov) if cov else 1.0)
        rows.append({"id": it["id"], "category": it["category"], "label": it["label"], "predicted": pred, "risk_score": out.report["risk_score"],
                     "correct": ok, "status": out.status, "tool_calls": out.tool_calls, "mode": out.mode})
    n = tp + fp + tn + fn
    div = lambda a, b: round(a / b, 4) if b else None  # noqa: E731
    prec, rec = div(tp, tp + fp), div(tp, tp + fn)
    f1 = round(2 * prec * rec / (prec + rec), 4) if prec and rec else (0.0 if prec is not None and rec is not None else None)
    done = [o for o in outcomes if o is not None]
    lat = [o.latency_ms for o in done]
    tok = [o.input_tokens + o.output_tokens for o in done]
    calls = sum(o.tool_calls for o in done)
    fails = sum(o.tool_failures for o in done)
    return {
        "n": n, "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "accuracy": div(tp + tn, n), "precision": prec, "recall": rec, "f1": f1,
        "false_positive_rate": div(fp, fp + tn), "false_negative_rate": div(fn, fn + tp),
        "abstentions": verdicts.get("insufficient_evidence", 0), "verdict_distribution": verdicts,
        "by_category": {k: {**v, "accuracy": div(v["correct"], v["n"])} for k, v in sorted(cats.items())},
        "latency_ms": {"avg": round(sum(lat) / len(lat), 2) if lat else None, "p50": percentile(lat, 50), "p95": percentile(lat, 95)},
        "tokens": {"avg_total": round(sum(tok) / len(tok), 1) if tok else None, "avg_input": round(sum(o.input_tokens for o in done) / len(done), 1) if done else None,
                   "avg_output": round(sum(o.output_tokens for o in done) / len(done), 1) if done else None, "total": sum(tok)},
        "estimated_cost_usd_total": round(sum(o.cost_usd for o in done), 4),
        "estimated_cost_usd_per_alert": round(sum(o.cost_usd for o in done) / len(done), 6) if done else None,
        "tool_call_success_rate": round(1 - fails / calls, 4) if calls else None,
        "investigation_completion_rate": round(sum(1 for o in done if o.status == "completed") / len(done), 4) if done else None,
        "avg_tool_calls": round(calls / len(done), 2) if done else None,
        "avg_evidence_coverage": round(sum(coverage_ratios) / len(coverage_ratios), 4) if coverage_ratios else None,
        "modes_observed": sorted({o.mode for o in done}),
        "misclassified": [r for r in rows if not r["correct"]],
        "results": rows,
    }


def _label_counts(items: list[dict]) -> dict:
    out: dict[str, int] = {}
    for i in items:
        out[i["label"]] = out.get(i["label"], 0) + 1
    return out


async def _run_config(run_id: str, config: str, items: list[dict], settings: Settings, dataset_meta: dict) -> None:  # noqa: C901
    started = datetime.now(timezone.utc)
    try:
        if config == "deterministic_baseline":
            orch = Orchestrator(settings, llm=None)
            outcomes: list[Outcome | None] = []
            for it in items:
                outcomes.append(await orch.investigate(AlertIn(**it["alert"]), force_deterministic=True, deterministic_label="deterministic_baseline"))
            model = None
            conditions = "Rule-based playbook, no LLM, same tools and scoring engine as agentic mode."
        else:
            llm = get_llm(settings)
            orch = Orchestrator(settings, llm=llm)
            sem = asyncio.Semaphore(4)

            async def one(it: dict) -> Outcome | None:
                async with sem:
                    return await orch.investigate(AlertIn(**it["alert"]))
            outcomes = list(await asyncio.gather(*[one(it) for it in items]))
            model = llm.model if llm else None
            conditions = f"Claude ({model}) chooses tools via native tool use; temperature 0; max_iterations={settings.max_iterations}."
        metrics = compute_metrics(items, outcomes)
        metrics["conditions"] = conditions
        metrics["dataset"] = {**dataset_meta, "evaluated": len(items), "label_counts": _label_counts(items)}
        status, notes = "completed", None
    except Exception as exc:  # noqa: BLE001
        log.exception("evaluation_failed", extra={"config": config})
        metrics, status, model, notes = None, "failed", None, f"{type(exc).__name__}"
    with database.SessionLocal() as db:
        run = db.get(EvaluationRun, run_id)
        run.status, run.metrics, run.model, run.notes = status, metrics, model, notes
        run.completed_at = datetime.now(timezone.utc)
        db.commit()
    log.info("evaluation_done", extra={"config": config, "status": status, "seconds": (datetime.now(timezone.utc) - started).total_seconds()})


def create_runs(db: Session, configs: list[str], limit: int | None, settings: Settings, dataset: str = "primary") -> tuple[list[EvaluationRun], list[dict]]:
    ds = load_dataset(settings, dataset)
    items = ds["alerts"][: limit] if limit else ds["alerts"]
    runs = []
    for cfg in configs:
        r = EvaluationRun(id=uuid.uuid4().hex, config=cfg, dataset_name=ds["_meta"]["name"], dataset_size=len(items), status="running")
        if cfg == "agentic_llm" and not get_llm(settings):
            r.status, r.completed_at = "skipped", datetime.now(timezone.utc)
            r.notes = "ANTHROPIC_API_KEY not configured. The agentic configuration was NOT run; no results exist for it."
        runs.append(r)
        db.add(r)
    db.commit()
    return runs, items


async def execute_runs(run_ids: dict[str, str], items: list[dict], settings: Settings | None = None, dataset: str = "primary") -> None:
    settings = settings or get_settings()
    ds = load_dataset(settings, dataset)
    meta = {k: v for k, v in ds["_meta"].items()}
    for cfg, rid in run_ids.items():
        await _run_config(rid, cfg, items, settings, meta)


def latest_runs(db: Session, dataset_name: str | None = None) -> dict:
    out = {}
    for cfg in CONFIGS:
        stmt = select(EvaluationRun).where(EvaluationRun.config == cfg)
        if dataset_name:
            stmt = stmt.where(EvaluationRun.dataset_name == dataset_name)
        r = db.scalars(stmt.order_by(EvaluationRun.created_at.desc()).limit(1)).first()
        out[cfg] = _serialize(r) if r else None
    return out


def _serialize(r: EvaluationRun) -> dict:
    return {"id": r.id, "config": r.config, "status": r.status, "dataset_name": r.dataset_name, "dataset_size": r.dataset_size, "model": r.model,
            "metrics": r.metrics, "notes": r.notes, "created_at": r.created_at.isoformat(),
            "completed_at": r.completed_at.isoformat() if r.completed_at else None}
