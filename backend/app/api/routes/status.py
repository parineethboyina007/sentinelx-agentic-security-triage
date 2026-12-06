"""Safe capability/status metadata. Never returns keys, prompts or email content."""
from fastapi import APIRouter, Depends

from app.ai import llm_status
from app.ai.anthropic_client import LLMError
from app.config import Settings, get_settings
from app.services import investigation_service as svc

router = APIRouter(prefix="/status", tags=["status"])


def build_status(settings: Settings) -> dict:
    snap = llm_status.snapshot()
    configured = settings.llm_enabled
    ok, err = snap["last_ok_at"], snap["last_error_at"]
    if not configured:
        state = "not_configured"
    elif err and (not ok or err > ok):
        state = "error"
    elif ok:
        state = "connected"
    else:
        state = "configured_unverified"
    problems = settings.config_problems()
    if state == "error" and snap["last_error_type"] == "AuthenticationError":
        problems.append("The provider rejected the API key (authentication error).")
    if state == "error" and snap["last_error_type"] == "NotFoundError":
        problems.append("The provider did not recognise ANTHROPIC_MODEL; check the model name.")
    claude_usable = configured and state != "error"
    modes = ["deterministic_baseline"] + (["claude_assisted"] if configured else [])
    return {
        "claude": {"configured": configured, "model": settings.anthropic_model if configured else None, "state": state,
                   "last_verified_at": ok.isoformat() if ok else None, "last_error_type": snap["last_error_type"] if state == "error" else None,
                   "problems": problems,
                   "label": {"connected": "Claude connected", "configured_unverified": "Claude configured — not yet verified",
                             "error": "Claude error — deterministic fallback in use", "not_configured": "Claude unavailable — deterministic mode"}[state]},
        "integrations": {
            "virustotal": {"configured": settings.virustotal_enabled, "live": settings.virustotal_enabled},
            "local_threat_intelligence": {"live": False, "provenance": "local_synthetic"},
            "reputation_provider": {"live": False, "provenance": "mock_provider_synthetic"},
            "live_external_integrations_configured": settings.virustotal_enabled,
        },
        "available_modes": modes,
        "default_mode": "claude_assisted" if claude_usable else "deterministic",
        "limits": {"max_iterations": settings.max_iterations, "max_execution_seconds": settings.max_execution_seconds,
                   "max_token_budget": settings.max_token_budget},
        "pricing_estimate_usd_per_mtok": {"input": settings.price_input_per_mtok, "output": settings.price_output_per_mtok},
    }


@router.get("")
def status(settings: Settings = Depends(get_settings)) -> dict:
    return build_status(settings)


@router.post("/verify")
async def verify(settings: Settings = Depends(get_settings)) -> dict:
    """Makes ONE tiny real API call (a few tokens) to confirm connectivity. Does nothing if Claude is not configured."""
    llm = svc.get_llm(settings)
    result: dict = {"attempted": False}
    if llm and llm.available:
        result["attempted"] = True
        try:
            r = await llm.create("Reply with the single word OK.", [{"role": "user", "content": "ping"}], [], 8)
            result.update(ok=True, input_tokens=r.input_tokens, output_tokens=r.output_tokens)
        except LLMError as exc:
            result.update(ok=False, error=str(exc)[:120])
    return {**build_status(settings), "verify": result}
