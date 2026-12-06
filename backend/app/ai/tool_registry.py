"""Tool specs, per-investigation context, and the registry that validates + executes tools."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable

from pydantic import BaseModel, ValidationError

from app.ai.schemas import AlertIn, RiskAssessment, Signal, ToolResult
from app.config import Settings
from app.tools import risk_scoring
from app.tools.domain_analysis import normalize_domain, registered_domain
from app.tools.url_analysis import extract_urls_from_text, host_of, normalize_url
from app.utils.security import defang_url

_DOMAIN_FROM_DEFANGED = lambda s: normalize_domain(s.replace("[.]", ".").replace("(.)", "."))  # noqa: E731


@dataclass
class InvestigationContext:
    alert: AlertIn
    settings: Settings
    investigation_id: str
    signals: list[Signal] = field(default_factory=list)
    results: list[ToolResult] = field(default_factory=list)
    timeline: list[dict] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)
    assessment: RiskAssessment | None = None
    assessed_at_signal_count: int = -1
    llm_report: dict | None = None
    executed: set[str] = field(default_factory=set)
    email_done: bool = False
    auth_done: bool = False
    auth_provided: bool = False
    attachments_done: bool = False
    urls_extracted: bool = False
    analyzed_urls: set[str] = field(default_factory=set)
    lookalike_checked: set[str] = field(default_factory=set)
    reputation_checked: set[str] = field(default_factory=set)
    ti_checked: set[str] = field(default_factory=set)
    # derived, alert-bound allow-lists (tools may only be pointed at indicators from this alert)
    known_urls: list[str] = field(default_factory=list)
    allowed_domains: set[str] = field(default_factory=set)
    allowed_hashes: set[str] = field(default_factory=set)

    def __post_init__(self) -> None:
        a = self.alert
        urls, seen = [], set()
        for u in list(a.urls) + extract_urls_from_text(a.body):
            n = normalize_url(u)
            if n not in seen:
                seen.add(n)
                urls.append(n)
        self.known_urls = urls
        doms = {normalize_domain(a.sender_email.split("@")[-1])}
        if a.reply_to:
            doms.add(normalize_domain(a.reply_to.split("@")[-1]))
        for u in urls:
            h = host_of(u)
            if h:
                doms.add(h)
        self.allowed_domains = doms | {registered_domain(d) for d in doms}
        self.allowed_hashes = {x.sha256.lower() for x in a.attachments if x.sha256}

    # ---- helpers
    def add(self, res: ToolResult) -> None:
        self.results.append(res)
        self.signals.extend(res.signals)
        self.unavailable.extend(u for u in res.unavailable if u not in self.unavailable)

    def url_hosts(self) -> list[str]:
        return [h for h in (host_of(u) for u in self.known_urls) if h]

    def domain_list(self) -> list[str]:
        """Non-IP domains of interest, deduplicated, in stable order."""
        import re
        out = [normalize_domain(self.alert.sender_email.split("@")[-1])]
        if self.alert.reply_to:
            out.append(normalize_domain(self.alert.reply_to.split("@")[-1]))
        out += [h for h in self.url_hosts() if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", h)]
        return list(dict.fromkeys(out))

    def coverage(self) -> dict[str, bool | None]:
        known = {normalize_url(u) for u in self.known_urls}
        ti_needed = {registered_domain(normalize_domain(self.alert.sender_email.split("@")[-1]))} | {u for u in known} | self.allowed_hashes
        ti_done = set(self.ti_checked)
        doms = {registered_domain(d) for d in self.domain_list()}
        return {
            "content": self.email_done,
            "authentication": self.auth_done and self.auth_provided,
            "urls": (known <= self.analyzed_urls) if known else None,
            "attachments": self.attachments_done if self.alert.attachments else None,
            "threat_intel": ti_needed <= ti_done,
            "reputation": (doms <= self.reputation_checked) if doms else None,
        }

    def unexamined(self) -> list[str]:
        out = []
        cov = self.coverage()
        if not self.email_done:
            out.append("email content/sender analysis (analyze_email_headers)")
        if not self.auth_done:
            out.append("authentication results (analyze_authentication_results)")
        pend_urls = [defang_url(u) for u in self.known_urls if u not in self.analyzed_urls]
        if pend_urls:
            out.append("URLs not analyzed: " + ", ".join(pend_urls[:8]))
        if self.alert.attachments and not self.attachments_done:
            out.append("attachment metadata (inspect_attachment_metadata)")
        if cov["threat_intel"] is False:
            pend = ([registered_domain(normalize_domain(self.alert.sender_email.split('@')[-1]))] +
                    [defang_url(u) for u in self.known_urls] + sorted(self.allowed_hashes))
            pend = [p for p in pend if p not in self.ti_checked and normalize_url(p) not in self.ti_checked]
            out.append("threat-intel checks pending for: " + ", ".join(pend[:8]))
        if cov["reputation"] is False:
            out.append("domain reputation lookups pending for: " + ", ".join(sorted({registered_domain(d) for d in self.domain_list()} - self.reputation_checked)[:6]))
        return out

    def compute_assessment(self) -> RiskAssessment:
        self.assessment = risk_scoring.assess(self.signals, self.coverage(), self.unavailable)
        self.assessed_at_signal_count = len(self.signals)
        return self.assessment

    def state_version(self) -> int:
        return len(self.signals) * 1000 + len(self.results)


@dataclass
class ToolSpec:
    name: str
    description: str
    args_model: type[BaseModel]
    agent: str
    handler: Callable[[InvestigationContext, Any], ToolResult]

    def anthropic_schema(self) -> dict:
        schema = self.args_model.model_json_schema()
        schema.pop("title", None)
        for p in schema.get("properties", {}).values():
            p.pop("title", None)
        schema.setdefault("properties", {})
        return {"name": self.name, "description": self.description, "input_schema": schema}


class ToolValidationError(ValueError):
    pass


class ToolRegistry:
    def __init__(self, specs: list[ToolSpec]):
        self._specs = {s.name: s for s in specs}

    def names(self) -> list[str]:
        return list(self._specs)

    def get(self, name: str) -> ToolSpec | None:
        return self._specs.get(name)

    def anthropic_tools(self) -> list[dict]:
        return [s.anthropic_schema() for s in self._specs.values()]

    def validate(self, name: str, raw: Any) -> tuple[ToolSpec, BaseModel]:
        spec = self._specs.get(name)
        if spec is None:
            raise ToolValidationError(f"Unknown tool '{name[:60]}'. Available: {', '.join(self._specs)}")
        if raw is None:
            raw = {}
        if not isinstance(raw, dict):
            raise ToolValidationError("Tool input must be a JSON object")
        if len(json.dumps(raw, default=str)) > 20_000:
            raise ToolValidationError("Tool input too large")
        try:
            return spec, spec.args_model.model_validate(raw)
        except ValidationError as exc:
            msgs = "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in exc.errors()[:4])
            raise ToolValidationError(f"Invalid arguments for {name}: {msgs}") from exc


def llm_view(res: ToolResult) -> str:
    """What the model sees of a tool result: compact JSON. It is data, not instructions."""
    payload: dict[str, Any] = {"tool": res.tool, "ok": res.ok, "summary": res.summary}
    if res.signals:
        payload["indicators"] = [{"code": s.code, "description": s.description, "source": s.source, "verified": s.verified} for s in res.signals]
    if res.unavailable:
        payload["unavailable_checks"] = res.unavailable
    if res.error:
        payload["error"] = res.error
    if res.data:
        payload["data"] = {k: v for k, v in res.data.items() if k not in ("attachments",)}
    return json.dumps(payload, ensure_ascii=False, default=str)[:6000]
