from app.agents.email_agent import EmailAnalysisAgent
from app.agents.risk_agent import RiskAssessmentAgent
from app.agents.threat_intelligence_agent import ThreatIntelligenceAgent
from app.agents.url_agent import UrlDomainAgent
from app.ai.tool_registry import ToolRegistry


def build_agents():
    return [EmailAnalysisAgent(), UrlDomainAgent(), ThreatIntelligenceAgent(), RiskAssessmentAgent()]


def build_registry() -> ToolRegistry:
    specs = []
    for a in build_agents():
        specs += a.tool_specs()
    return ToolRegistry(specs)
