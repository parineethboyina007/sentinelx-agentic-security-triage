"""Shared base for specialist agents. A specialist OWNS a set of tools (its capability surface)
and can execute its own deterministic playbook; the LLM orchestrator decides which specialist
tools to invoke through Claude's native tool-use interface."""
from __future__ import annotations

from typing import Awaitable, Callable

from pydantic import BaseModel, ConfigDict

from app.ai.tool_registry import InvestigationContext, ToolSpec

# (tool_name, args) -> awaitable executing through the traced, validated orchestrator path
ToolCaller = Callable[[str, dict], Awaitable[None]]


class SpecialistAgent:
    name: str = "Specialist"

    def tool_specs(self) -> list[ToolSpec]:
        raise NotImplementedError

    async def run_playbook(self, ctx: InvestigationContext, call: ToolCaller) -> None:
        """Deterministic playbook used by the rule-based baseline / demo mode."""
        raise NotImplementedError


class StrictArgs(BaseModel):
    """Tool argument models forbid unknown fields (e.g. an injected `risk_score`)."""
    model_config = ConfigDict(extra="forbid")


class NoArgs(StrictArgs):
    pass
