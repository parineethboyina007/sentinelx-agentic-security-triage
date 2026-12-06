import json

from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, status
from sqlalchemy.orm import Session

from app.ai.schemas import AlertIn, AnalyzeResponse
from app.config import Settings, get_settings
from app.database import get_db
from app.services import investigation_service as svc

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.post("/analyze", response_model=AnalyzeResponse, status_code=status.HTTP_202_ACCEPTED)
async def analyze(alert: AlertIn, background: BackgroundTasks, mode: Literal["auto", "deterministic", "claude"] = Query("auto"),
                  db: Session = Depends(get_db), settings: Settings = Depends(get_settings)):
    """Accepts an alert and starts an investigation. `mode`: auto (Claude when available) | deterministic | claude (explicit; falls back with a notice).
    Poll /investigations/{id} and /investigations/{id}/traces."""
    d = svc.resolve_mode(settings, mode)
    inv = svc.create_investigation(db, alert, requested_mode=mode, fallback_reason=d.fallback_reason)
    background.add_task(svc.run_investigation, inv.id, alert, settings, mode)
    planned = "agentic_llm" if d.use_llm else d.label
    msg = "Investigation started." + (" Claude will choose investigation tools (native tool use)." if d.use_llm else " Deterministic playbook: Claude is NOT used.")
    return AnalyzeResponse(investigation_id=inv.id, status="queued", mode=planned, requested_mode=mode, fallback_reason=d.fallback_reason, message=msg)


@router.get("/samples")
def samples(settings: Settings = Depends(get_settings)) -> dict:
    with open(settings.datasets_dir / "sample_alerts.json", encoding="utf-8") as f:
        return json.load(f)
