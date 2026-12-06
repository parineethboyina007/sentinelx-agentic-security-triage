"""API response schemas."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class InvestigationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    alert_name: str
    sender_domain: str
    subject: str
    status: str
    mode: str | None
    model: str | None
    verdict: str | None
    severity: str | None
    risk_score: int | None
    confidence: float | None
    is_synthetic_demo: bool
    created_at: datetime
    completed_at: datetime | None
    duration_ms: float | None
    cost_usd: float
    requested_mode: str | None = None
    fallback_reason: str | None = None


class InvestigationList(BaseModel):
    total: int
    items: list[InvestigationSummary]


class InvestigationDetail(InvestigationSummary):
    summary: str | None
    report: dict[str, Any] | None
    termination_reason: str | None
    error: str | None
    input_tokens: int
    output_tokens: int
    iterations: int
    tool_calls: int
    tool_failures: int
    llm_calls: int
    retries: int
    alert: dict[str, Any]
    evidence: list[dict[str, Any]]


class TraceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    trace_id: str
    step: int
    agent: str
    kind: str
    tool_name: str | None
    arguments: dict[str, Any]
    started_at: datetime
    ended_at: datetime
    duration_ms: float
    success: bool
    output_summary: str
    model: str | None
    input_tokens: int
    output_tokens: int
    cost_usd: float
    retry_count: int
    error: str | None
    initiated_by: str = "orchestrator"


class TraceResponse(BaseModel):
    investigation_id: str
    status: str
    mode: str | None
    traces: list[TraceOut]
    totals: dict[str, Any]


class EvaluateRequest(BaseModel):
    configs: list[str] = ["deterministic_baseline", "agentic_llm"]
    limit: int | None = None
    dataset: str = "primary"      # primary | holdout
