from __future__ import annotations

from pydantic import BaseModel, Field

from app.agents.base import NoArgs, SpecialistAgent, StrictArgs, ToolCaller
from app.ai.schemas import ToolResult
from app.ai.tool_registry import InvestigationContext, ToolSpec, ToolValidationError
from app.tools import risk_scoring
from app.utils.security import sanitize_llm_text


class ReportArgs(StrictArgs):
    summary: str = Field(min_length=10, max_length=2500, description="Evidence-based summary of the investigation (3-6 sentences).")
    key_findings: list[str] = Field(default_factory=list, max_length=10, description="Confirmed findings reported by tools.")
    hypotheses: list[str] = Field(default_factory=list, max_length=8, description="Your inferences, NOT verified by tools.")
    recommended_actions: list[str] = Field(default_factory=list, max_length=8, description="Recommendations for a human responder.")
    missing_information: list[str] = Field(default_factory=list, max_length=8, description="Evidence that would improve confidence.")


def _risk(ctx: InvestigationContext, _a: NoArgs) -> ToolResult:
    a = ctx.compute_assessment()
    return ToolResult(tool="calculate_risk_score",
                      summary=f"risk_score={a.risk_score} severity={a.severity} verdict={a.verdict} confidence={a.confidence}",
                      data={"risk_score": a.risk_score, "severity": a.severity, "verdict": a.verdict, "confidence": a.confidence,
                            "confidence_basis": a.confidence_basis, "top_signals": a.breakdown[:8],
                            "missing": a.missing, "note": "Computed by deterministic rules; not modifiable by the model."})


def _report(ctx: InvestigationContext, a: ReportArgs) -> ToolResult:
    if ctx.assessment is None or ctx.assessed_at_signal_count != len(ctx.signals):
        raise ToolValidationError("Call calculate_risk_score (after your last evidence-gathering call) before generate_investigation_report")
    clean = lambda xs: [sanitize_llm_text(x, 500) for x in xs]  # noqa: E731
    ctx.llm_report = {"summary": sanitize_llm_text(a.summary, 2500), "key_findings": clean(a.key_findings),
                      "hypotheses": clean(a.hypotheses), "recommended_actions": clean(a.recommended_actions),
                      "missing_information": clean(a.missing_information)}
    return ToolResult(tool="generate_investigation_report", summary="Report narrative recorded", data={"recorded": True})


class RiskAssessmentAgent(SpecialistAgent):
    name = "RiskAssessmentAgent"

    def tool_specs(self) -> list[ToolSpec]:
        return [
            ToolSpec("calculate_risk_score",
                     "Compute the deterministic risk score (0-100), severity, verdict and confidence from ALL evidence gathered so far. Takes no arguments - "
                     "you cannot supply or alter scores. Call after evidence gathering, before generate_investigation_report.",
                     NoArgs, self.name, _risk),
            ToolSpec("generate_investigation_report",
                     "FINAL step. Submit your narrative: summary, confirmed key findings, hypotheses (unverified), recommended actions for a human responder, "
                     "and missing information. Requires calculate_risk_score to have been called on the latest evidence. Ends the investigation.",
                     ReportArgs, self.name, _report),
        ]

    async def run_playbook(self, ctx: InvestigationContext, call: ToolCaller) -> None:
        await call("calculate_risk_score", {})


def template_summary(ctx: InvestigationContext) -> str:
    a = ctx.assessment
    assert a is not None
    top = [s.description for s in sorted((s for s in a.signals if s.weight > 0), key=lambda s: -s.weight)[:3]]
    base = (f"Deterministic analysis produced verdict '{a.verdict}' (risk {a.risk_score}/100, severity {a.severity}, confidence {a.confidence}). ")
    if top:
        base += "Main indicators: " + "; ".join(top) + ". "
    else:
        base += "No suspicious indicators were found in the evidence examined. "
    if a.missing:
        base += f"{len(a.missing)} check(s) were unavailable or not performed; see missing information."
    return base
