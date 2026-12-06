"""Pydantic models for alerts, signals, tool results, traces and reports."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

Verdict = Literal["malicious", "suspicious", "benign", "insufficient_evidence"]
Severity = Literal["Critical", "High", "Medium", "Low", "Informational"]
SignalSource = Literal["deterministic_rule", "local_synthetic_intel", "mock_provider", "external_provider"]


class AttachmentMeta(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    size_bytes: int | None = Field(default=None, ge=0, le=2_000_000_000)
    mime_type: str | None = Field(default=None, max_length=100)
    sha256: str | None = Field(default=None, pattern=r"^[A-Fa-f0-9]{64}$")
    password_protected: bool | None = None
    contains_macros: bool | None = None


class AuthResults(BaseModel):
    spf: str | None = Field(default=None, max_length=40)
    dkim: str | None = Field(default=None, max_length=40)
    dmarc: str | None = Field(default=None, max_length=40)

    @field_validator("spf", "dkim", "dmarc")
    @classmethod
    def _norm(cls, v: str | None) -> str | None:
        return v.strip().lower() if v and v.strip() else None


class AlertIn(BaseModel):
    """Incoming security alert. All fields are untrusted data."""
    alert_name: str = Field(min_length=1, max_length=200)
    sender_email: str = Field(min_length=3, max_length=320)
    sender_display_name: str | None = Field(default=None, max_length=200)
    reply_to: str | None = Field(default=None, max_length=320)
    recipient_email: str | None = Field(default=None, max_length=320)
    subject: str = Field(default="", max_length=500)
    body: str = Field(default="", max_length=20_000)
    sender_domain: str | None = Field(default=None, max_length=255)
    urls: list[str] = Field(default_factory=list, max_length=25)
    attachments: list[AttachmentMeta] = Field(default_factory=list, max_length=15)
    authentication_results: AuthResults | None = None
    is_synthetic_demo: bool = False

    @field_validator("sender_email", "reply_to", "recipient_email")
    @classmethod
    def _email(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        v = v.strip()
        if v.count("@") != 1 or " " in v or v.startswith("@") or v.endswith("@"):
            raise ValueError("invalid email address")
        return v

    @field_validator("urls")
    @classmethod
    def _urls(cls, v: list[str]) -> list[str]:
        cleaned = []
        for u in v:
            u = u.strip()
            if not u:
                continue
            if len(u) > 2048:
                raise ValueError("url too long (max 2048)")
            cleaned.append(u)
        return cleaned


class Signal(BaseModel):
    code: str
    description: str
    weight: int  # positive = raises risk, negative = lowers risk
    category: Literal["email", "authentication", "url", "domain", "attachment", "threat_intel", "reputation", "content_safety"]
    source: SignalSource = "deterministic_rule"
    verified: bool = True  # False => hypothesis/unverified indicator
    evidence: str = ""


class ToolResult(BaseModel):
    tool: str
    ok: bool = True
    summary: str
    signals: list[Signal] = Field(default_factory=list)
    data: dict[str, Any] = Field(default_factory=dict)
    unavailable: list[str] = Field(default_factory=list)  # checks that could not be performed
    error: str | None = None


class TraceRecord(BaseModel):
    trace_id: str
    investigation_id: str
    step: int
    agent: str
    kind: Literal["llm_call", "tool_call", "orchestrator_decision", "guard"]
    tool_name: str | None = None
    arguments: dict[str, Any] = Field(default_factory=dict)
    started_at: datetime
    ended_at: datetime
    duration_ms: float
    success: bool = True
    output_summary: str = ""
    model: str | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    retry_count: int = 0
    error: str | None = None
    # who caused this event: Claude chose the tool / the deterministic playbook ran it / orchestrator bookkeeping / a guardrail fired
    initiated_by: Literal["claude", "deterministic_playbook", "orchestrator", "guardrail"] = "orchestrator"


class RiskAssessment(BaseModel):
    risk_score: int
    severity: Severity
    verdict: Verdict
    confidence: float
    confidence_basis: str
    signals: list[Signal]
    supporting: list[str]
    contradicting: list[str]
    missing: list[str]
    coverage: dict[str, bool | None]
    breakdown: list[dict[str, Any]] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class AnalyzeResponse(BaseModel):
    investigation_id: str
    status: str
    mode: str                      # mode the investigation is planned to run in
    requested_mode: str = "auto"
    fallback_reason: str | None = None   # set when the requested mode could not be honoured
    message: str
