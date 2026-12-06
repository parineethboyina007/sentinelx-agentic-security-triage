from fastapi import APIRouter
from sqlalchemy import text

from app import database
from app.config import get_settings

router = APIRouter(tags=["health"])


@router.get("/health")
def health() -> dict:
    s = get_settings()
    db_ok = True
    try:
        with database.engine.connect() as c:
            c.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001
        db_ok = False
    return {
        "status": "ok" if db_ok else "degraded",
        "database": "ok" if db_ok else "unavailable",
        "llm": {"configured": s.llm_enabled, "model": s.anthropic_model if s.llm_enabled else None,
                "mode": "agentic_llm" if s.llm_enabled else "deterministic_demo"},
        "integrations": {"virustotal": "enabled" if s.virustotal_enabled else "disabled (no API key)"},
        "limits": {"max_iterations": s.max_iterations, "max_execution_seconds": s.max_execution_seconds, "max_token_budget": s.max_token_budget},
    }
