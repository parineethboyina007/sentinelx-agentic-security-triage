from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field

from app.agents.base import SpecialistAgent, StrictArgs, ToolCaller
from app.ai.schemas import ToolResult
from app.ai.tool_registry import InvestigationContext, ToolSpec, ToolValidationError, _DOMAIN_FROM_DEFANGED
from app.tools import threat_intelligence as ti
from app.tools.domain_analysis import registered_domain
from app.tools.url_analysis import host_of, normalize_url
from app.utils.security import defang_url


class TIArgs(StrictArgs):
    indicator: str = Field(min_length=3, max_length=2048, description="Domain, URL, IP or SHA-256 hash taken from this alert.")
    indicator_type: Literal["auto", "domain", "url", "ip", "hash"] = "auto"


def _ti(ctx: InvestigationContext, a: TIArgs) -> ToolResult:
    raw = a.indicator.strip()
    if a.indicator_type != "auto":
        itype = a.indicator_type
    elif raw.lower().startswith(("http", "hxxp")):
        itype = "url"
    else:
        itype = ti.infer_type(raw.replace("[.]", ".").replace("[:]", ":"))
    results: list[ToolResult] = []
    if itype == "hash":
        h = raw.lower()
        if h not in ctx.allowed_hashes:
            raise ToolValidationError("Hash is not an attachment hash from this alert")
        results.append(ti.check_indicator(h, "hash", ctx.settings))
        ctx.ti_checked.add(h)
    elif itype == "url":
        n = normalize_url(raw)
        if n not in {normalize_url(u) for u in ctx.known_urls}:
            raise ToolValidationError("URL is not part of this alert")
        results.append(ti.check_indicator(n, "url", ctx.settings))
        host = host_of(n)
        results.append(ti.check_indicator(host, "ip" if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host) else "domain", ctx.settings))
        ctx.ti_checked.add(n)
    elif itype in ("domain", "ip"):
        d = _DOMAIN_FROM_DEFANGED(raw)
        if d not in ctx.allowed_domains and registered_domain(d) not in ctx.allowed_domains:
            raise ToolValidationError("Indicator is not part of this alert")
        results.append(ti.check_indicator(d, itype, ctx.settings))
        ctx.ti_checked.add(registered_domain(d))
        ctx.ti_checked.add(d)
    else:
        raise ToolValidationError(f"Unsupported indicator type {itype}")
    merged = ToolResult(tool="check_local_threat_intelligence", summary=" | ".join(r.summary for r in results),
                        signals=[s for r in results for s in r.signals],
                        data={"checks": [r.data for r in results], "source": "local_synthetic"})
    return merged


class ThreatIntelligenceAgent(SpecialistAgent):
    name = "ThreatIntelligenceAgent"

    def tool_specs(self) -> list[ToolSpec]:
        return [ToolSpec("check_local_threat_intelligence",
                         "Correlate ONE indicator (domain, URL, IP or attachment SHA-256) from this alert with the LOCAL SYNTHETIC threat-intelligence dataset. "
                         "Results are demonstration data, not real-world intelligence; a miss is not evidence of safety. For URLs the host is checked too.",
                         TIArgs, self.name, _ti)]

    async def run_playbook(self, ctx: InvestigationContext, call: ToolCaller) -> None:
        await call("check_local_threat_intelligence", {"indicator": registered_domain(ctx.alert.sender_email.split("@")[-1].lower()), "indicator_type": "domain"})
        for u in list(ctx.known_urls):
            await call("check_local_threat_intelligence", {"indicator": defang_url(u), "indicator_type": "url"})
        for h in sorted(ctx.allowed_hashes):
            await call("check_local_threat_intelligence", {"indicator": h, "indicator_type": "hash"})
