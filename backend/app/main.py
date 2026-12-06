from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import alerts, dashboard, evaluation, health, investigations, status
from app.config import get_settings
from app.database import init_db
from app.utils.logging import configure_logging, get_logger

settings = get_settings()
configure_logging(settings.log_level)
log = get_logger("app")


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    log.info("startup", extra={"llm_enabled": settings.llm_enabled, "virustotal_enabled": settings.virustotal_enabled, "model": settings.anthropic_model if settings.llm_enabled else None})
    yield


app = FastAPI(title="SentinelX", version="1.0.0", description="Agentic security alert triage & investigation (defensive, recommendation-only).", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
                   allow_methods=["GET", "POST"], allow_headers=["Content-Type"])


@app.middleware("http")
async def limit_request_size(request: Request, call_next):
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > settings.max_request_bytes:
        return JSONResponse({"detail": "Request body too large"}, status_code=413)
    return await call_next(request)


@app.exception_handler(Exception)
async def unhandled(_: Request, exc: Exception):
    log.error("unhandled_error", extra={"error_type": type(exc).__name__})
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


for r in (alerts.router, investigations.router, dashboard.router, evaluation.router, health.router, status.router):
    app.include_router(r, prefix="/api")
