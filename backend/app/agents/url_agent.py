from __future__ import annotations

from pydantic import BaseModel, Field

from app.agents.base import SpecialistAgent, StrictArgs, ToolCaller
from app.ai.schemas import ToolResult
from app.ai.tool_registry import InvestigationContext, ToolSpec, ToolValidationError, _DOMAIN_FROM_DEFANGED
from app.tools import domain_analysis, url_analysis
from app.tools.domain_analysis import registered_domain
from app.utils.security import defang_url


class UrlArgs(StrictArgs):
    url: str = Field(min_length=4, max_length=2048, description="A URL from this alert, exactly as shown (defanged form accepted).")


class DomainArgs(StrictArgs):
    domain: str = Field(min_length=3, max_length=255, description="A domain from this alert (sender, reply-to or a URL host).")


def _require_known_domain(ctx: InvestigationContext, raw: str) -> str:
    d = _DOMAIN_FROM_DEFANGED(raw)
    if not domain_analysis.is_valid_domain(d):
        raise ToolValidationError(f"'{raw[:80]}' is not a valid domain")
    if d not in ctx.allowed_domains and registered_domain(d) not in ctx.allowed_domains:
        raise ToolValidationError("Domain is not part of this alert (sender, reply-to or URL hosts); refusing to look up unrelated domains")
    return d


def _url(ctx: InvestigationContext, a: UrlArgs) -> ToolResult:
    n = url_analysis.normalize_url(a.url)
    if n not in {url_analysis.normalize_url(u) for u in ctx.known_urls}:
        raise ToolValidationError("URL is not part of this alert; refusing to analyze unrelated URLs")
    res = url_analysis.analyze_url(n)
    ctx.analyzed_urls.add(n)
    return res


def _lookalike(ctx: InvestigationContext, a: DomainArgs) -> ToolResult:
    d = _require_known_domain(ctx, a.domain)
    res = domain_analysis.lookalike_tool(d)
    ctx.lookalike_checked.add(d)
    return res


def _reputation(ctx: InvestigationContext, a: DomainArgs) -> ToolResult:
    d = _require_known_domain(ctx, a.domain)
    res = domain_analysis.lookup_reputation(d, ctx.settings)
    ctx.reputation_checked.add(registered_domain(d))
    return res


class UrlDomainAgent(SpecialistAgent):
    name = "UrlDomainIntelligenceAgent"

    def tool_specs(self) -> list[ToolSpec]:
        return [
            ToolSpec("analyze_url_structure",
                     "Static structural analysis of ONE URL from this alert (IP host, punycode, suspicious TLD, brand in subdomain, shorteners, userinfo '@', "
                     "encoding tricks, credential paths, redirects). The URL is never visited.", UrlArgs, self.name, _url),
            ToolSpec("detect_lookalike_domain",
                     "Check whether ONE domain from this alert imitates a protected brand (homoglyph, typosquat, brand-in-domain, punycode).",
                     DomainArgs, self.name, _lookalike),
            ToolSpec("lookup_domain_reputation",
                     "Look up reputation for ONE domain from this alert via a MOCK provider (synthetic data) and, only if configured, VirusTotal (metadata only).",
                     DomainArgs, self.name, _reputation),
        ]

    async def run_playbook(self, ctx: InvestigationContext, call: ToolCaller) -> None:
        for u in list(ctx.known_urls):
            await call("analyze_url_structure", {"url": defang_url(u)})
        for d in ctx.domain_list():
            await call("detect_lookalike_domain", {"domain": d})
        for reg in dict.fromkeys(registered_domain(d) for d in ctx.domain_list()):
            await call("lookup_domain_reputation", {"domain": reg})
