from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.schemas import EvaluateRequest
from app.services import evaluation_service as ev

router = APIRouter(tags=["evaluation"])


@router.post("/evaluate", status_code=202)
async def evaluate(req: EvaluateRequest, background: BackgroundTasks, db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    """Run the labelled evaluation. Deterministic baseline always runs; the agentic config runs only with an API key."""
    bad = [c for c in req.configs if c not in ev.CONFIGS]
    if bad or not req.configs:
        raise HTTPException(422, f"configs must be a non-empty subset of {list(ev.CONFIGS)}")
    if req.limit is not None and req.limit < 1:
        raise HTTPException(422, "limit must be >= 1")
    if req.dataset not in ev.DATASETS:
        raise HTTPException(422, f"dataset must be one of {list(ev.DATASETS)}")
    runs, items = ev.create_runs(db, req.configs, req.limit, settings, req.dataset)
    to_run = {r.config: r.id for r in runs if r.status == "running"}
    if to_run:
        background.add_task(ev.execute_runs, to_run, items, settings, req.dataset)
    return {"runs": [{"id": r.id, "config": r.config, "status": r.status, "notes": r.notes} for r in runs], "dataset_size": len(items)}


@router.get("/evaluate/latest")
def latest(dataset: str = "primary", db: Session = Depends(get_db), settings: Settings = Depends(get_settings)) -> dict:
    if dataset not in ev.DATASETS:
        raise HTTPException(422, f"dataset must be one of {list(ev.DATASETS)}")
    ds = ev.load_dataset(settings, dataset)["_meta"]
    return {"dataset": ds, "datasets_available": list(ev.DATASETS), "claude_configured": settings.llm_enabled,
            "runs": ev.latest_runs(db, ds["name"]),
            "explanation": {
                "deterministic_baseline": "Fixed rule-based playbook: every applicable tool is run in a pre-set order, then the deterministic scoring engine decides. No LLM.",
                "agentic_llm": "Claude decides which tools to call via native tool use, bounded by iteration/time/token limits; the same deterministic engine still computes score/verdict. "
                               "Differences between the two configurations therefore come from tool selection/coverage; the LLM's narrative is reported separately and never changes the verdict."}}
