from __future__ import annotations

from pydantic import BaseModel

from app.agents.base import NoArgs, SpecialistAgent, StrictArgs, ToolCaller
from app.ai.schemas import ToolResult
from app.ai.tool_registry import InvestigationContext, ToolSpec
from app.tools import attachment_analysis, email_analysis


def _email(ctx: InvestigationContext, _a: NoArgs) -> ToolResult:
    res = email_analysis.analyze_email_content(ctx.alert)
    ctx.email_done = True
    return res


def _auth(ctx: InvestigationContext, _a: NoArgs) -> ToolResult:
    res = email_analysis.analyze_authentication(ctx.alert)
    ctx.auth_done = True
    ctx.auth_provided = bool(res.data.get("provided"))
    return res


def _extract(ctx: InvestigationContext, _a: NoArgs) -> ToolResult:
    res, urls = email_analysis.extract_urls_tool(ctx.alert)
    ctx.urls_extracted = True
    # known_urls was already derived from alert + body in the context; keep it authoritative
    merged = list(dict.fromkeys(ctx.known_urls + urls))
    ctx.known_urls = merged
    return res


def _attach(ctx: InvestigationContext, _a: NoArgs) -> ToolResult:
    res = attachment_analysis.inspect_attachments(ctx.alert)
    ctx.attachments_done = True
    return res


class EmailAnalysisAgent(SpecialistAgent):
    name = "EmailAnalysisAgent"

    def tool_specs(self) -> list[ToolSpec]:
        return [
            ToolSpec("analyze_email_headers",
                     "Analyze the alert's sender address, Reply-To, display name, subject and body for impersonation, urgency, credential-request, "
                     "payment-fraud (BEC) and prompt-injection indicators. Takes no arguments; operates on the alert under investigation.",
                     NoArgs, self.name, _email),
            ToolSpec("analyze_authentication_results",
                     "Evaluate SPF/DKIM/DMARC results supplied with the alert. If none were supplied, reports that authentication could NOT be verified. No arguments.",
                     NoArgs, self.name, _auth),
            ToolSpec("extract_urls",
                     "Extract and defang all URLs from the supplied URL list and the email body. Call before URL analysis when the body may contain links not listed. No arguments.",
                     NoArgs, self.name, _extract),
            ToolSpec("inspect_attachment_metadata",
                     "Statically inspect attachment METADATA (extension, double extension, macros, password protection, MIME mismatch). Files are never opened. No arguments.",
                     NoArgs, self.name, _attach),
        ]

    async def run_playbook(self, ctx: InvestigationContext, call: ToolCaller) -> None:
        await call("analyze_email_headers", {})
        await call("analyze_authentication_results", {})
        await call("extract_urls", {})
        if ctx.alert.attachments:
            await call("inspect_attachment_metadata", {})
