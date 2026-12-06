from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.services import metrics_service as ms

router = APIRouter(prefix="/dashboard", tags=["dashboard"])


@router.get("/stats")
def stats(db: Session = Depends(get_db)) -> dict:
    return ms.dashboard_stats(db)


@router.get("/metrics")
def metrics(db: Session = Depends(get_db)) -> dict:
    return ms.operational_metrics(db)
