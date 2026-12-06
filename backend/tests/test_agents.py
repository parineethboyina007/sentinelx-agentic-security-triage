import pytest

from app.agents.orchestrator import Orchestrator
from app.ai.anthropic_client import LLMError
from app.ai.schemas import AlertIn
from app.ai.tool_registry import ToolValidationError
from app.agents.registry import build_registry
from tests.fakes import ScriptedLLM, text, tu
from tests.conftest import make_alert

PHISH = dict(alert_name="phish", sender_email="no-reply@paypa1-secure-login.top", sender_display_name="PayPal Security", subject="Verify your account",
             body="Your account will be suspended within 24 hours. Verify your account password now: http://paypa1-secure-login.top/signin/verify",
             urls=["http://paypa1-secure-login.top/signin/verify"], authentication_results={"spf": "fail", "dkim": "none", "dmarc": "fail"})
DOM = "paypa1-secure-login.top"
URL = "hxxp://paypa1-secure-login[.]top/signin/verify"


def full_script():
    return [
        [text("Start with sender analysis."), tu("analyze_email_headers", id="1"), tu("analyze_authentication_results", id="2"),
         tu("analyze_url_structure", {"url": URL}, id="3"), tu("detect_lookalike_domain", {"domain": DOM}, id="4"),
         tu("lookup_domain_reputation", {"domain": DOM}, id="5"), tu("check_local_threat_intelligence", {"indicator": DOM, "indicator_type": "domain"}, id="6"),
         tu("check_local_threat_intelligence", {"indicator": URL, "indicator_type": "url"}, id="7")],
        [tu("calculate_risk_score", id="8")],
        [tu("generate_investigation_report", {"summary": "Credential phishing from a lookalike domain matching synthetic intel.",
                                              "key_findings": ["Lookalike domain"], "hypotheses": ["Likely kit-based harvesting"],
                                              "recommended_actions": ["Escalate to IR"], "missing_information": []}, id="9")],
    ]


async def test_agentic_happy_path(settings):
    llm = ScriptedLLM(full_script())
    o = await Orchestrator(settings, llm=llm).investigate(AlertIn(**PHISH))
    assert o.mode == "agentic_llm" and o.model == "fake-model-for-tests"
    assert o.status == "completed" and o.termination_reason == "report_generated"
    r = o.report
    assert r["verdict"] == "malicious" and r["summary_source"] == "llm" and "Credential phishing" in r["summary"]
    assert r["llm_assessment"]["hypotheses"] == ["Likely kit-based harvesting"]
    assert o.llm_calls == 3 and o.input_tokens == 300 and o.output_tokens == 150 and o.cost_usd > 0
    kinds = {t.kind for t in o.traces}
    assert {"llm_call", "tool_call", "orchestrator_decision"} <= kinds
    agents = {t.agent for t in o.traces if t.kind == "tool_call"}
    assert {"EmailAnalysisAgent", "UrlDomainIntelligenceAgent", "ThreatIntelligenceAgent", "RiskAssessmentAgent"} <= agents
    # the model saw untrusted data inside delimiters, defanged
    first = llm.calls[0]["messages"][0]["content"]
    assert "<untrusted_alert_data>" in first and "http://paypa1" not in first
    assert len(llm.calls[0]["tools"]) == 10


async def test_deterministic_mode_without_api_key_is_labelled(settings):
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    assert o.mode == "deterministic_demo" and o.model is None and o.input_tokens == 0
    assert any("Claude was NOT used" in n for n in o.report["notes"])
    assert o.report["summary_source"] == "deterministic_template" and o.report["verdict"] == "malicious"


async def test_unavailable_llm_object_falls_back_to_deterministic(settings):
    class Dead(ScriptedLLM):
        available = False
    o = await Orchestrator(settings, llm=Dead([])).investigate(AlertIn(**PHISH))
    assert o.mode == "deterministic_demo"


async def test_max_iterations_and_duplicate_prevention(settings):
    s = settings.model_copy(update={"max_iterations": 3})
    llm = ScriptedLLM([[tu("analyze_email_headers", id=f"x{i}")] for i in range(10)])
    o = await Orchestrator(s, llm=llm).investigate(AlertIn(**PHISH))
    assert o.termination_reason == "max_iterations" and o.llm_calls == 3 and o.status == "degraded"
    assert sum(1 for t in o.traces if t.kind == "guard" and t.error == "duplicate_call") == 2
    assert o.report["verdict"] in ("malicious", "suspicious", "insufficient_evidence")  # still produces a (partial) report
    assert o.report["missing_information"]  # incomplete evidence is declared


async def test_token_budget_terminates(settings):
    s = settings.model_copy(update={"max_token_budget": 100})
    o = await Orchestrator(s, llm=ScriptedLLM(full_script())).investigate(AlertIn(**PHISH))
    assert o.termination_reason == "token_budget_exhausted" and o.llm_calls == 1


async def test_execution_time_limit(settings):
    s = settings.model_copy(update={"max_execution_seconds": -1.0})
    o = await Orchestrator(s, llm=ScriptedLLM(full_script())).investigate(AlertIn(**PHISH))
    assert o.termination_reason == "max_execution_time" and o.llm_calls == 0


async def test_llm_provider_failure_degrades_gracefully(settings):
    o = await Orchestrator(settings, llm=ScriptedLLM([LLMError("Provider error: RateLimitError")])).investigate(AlertIn(**PHISH))
    assert o.status == "degraded" and o.termination_reason == "llm_unavailable"
    assert any(t.kind == "llm_call" and not t.success for t in o.traces)
    assert o.report["summary_source"] == "deterministic_template"


async def test_invalid_llm_response_empty_content(settings):
    o = await Orchestrator(settings, llm=ScriptedLLM([[]])).investigate(AlertIn(**PHISH))
    assert o.termination_reason == "invalid_llm_response" and o.status == "degraded"


async def test_unknown_tool_and_malformed_args_are_rejected_not_fatal(settings):
    steps = [[tu("rm_rf", {"path": "/"}, id="a"), tu("analyze_url_structure", {"url": 123}, id="b"), tu("analyze_url_structure", "notadict", id="c"),
              tu("analyze_email_headers", id="d")],
             [text("done")], [text("done again")]]
    llm = ScriptedLLM(steps)
    o = await Orchestrator(settings, llm=llm).investigate(AlertIn(**PHISH))
    guards = [t for t in o.traces if t.kind == "guard" and t.tool_name]
    assert len(guards) == 3 and o.tool_failures >= 3
    # results for every tool_use were fed back (API requires it) and the valid call still executed
    fed = llm.calls[1]["messages"][-1]["content"]
    assert len(fed) == 4 and sum(1 for b in fed if b.get("is_error")) == 3
    assert any(t.tool_name == "analyze_email_headers" and t.success for t in o.traces)


async def test_model_cannot_set_risk_score(settings):
    llm = ScriptedLLM([[tu("calculate_risk_score", {"risk_score": 0, "verdict": "benign"}, id="z")], [text("ok")], [text("ok")]])
    o = await Orchestrator(settings, llm=llm).investigate(AlertIn(**PHISH))
    assert any(t.kind == "guard" and t.tool_name == "calculate_risk_score" for t in o.traces)
    assert o.report["verdict"] != "benign"


async def test_tools_cannot_be_pointed_outside_the_alert(settings):
    steps = [[tu("lookup_domain_reputation", {"domain": "attacker-exfil.com"}, id="1"), tu("check_local_threat_intelligence", {"indicator": "evil.example"}, id="2"),
              tu("analyze_url_structure", {"url": "https://unrelated.example/x"}, id="3")], [text("x")], [text("x")]]
    o = await Orchestrator(settings, llm=ScriptedLLM(steps)).investigate(AlertIn(**PHISH))
    rejected = [t for t in o.traces if t.kind == "guard" and t.error == "unbound_argument"]
    assert len(rejected) == 3


async def test_report_requires_fresh_risk_score(settings):
    steps = [[tu("analyze_email_headers", id="1")], [tu("generate_investigation_report", {"summary": "premature summary text here"}, id="2")], [text("x")], [text("x")]]
    o = await Orchestrator(settings, llm=ScriptedLLM(steps)).investigate(AlertIn(**PHISH))
    assert o.report["summary_source"] == "deterministic_template"


async def test_coverage_gate_blocks_premature_report_once(settings):
    steps = [[tu("analyze_email_headers", id="1"), tu("calculate_risk_score", id="2")],
             [tu("generate_investigation_report", {"summary": "Premature conclusion without URL checks."}, id="3")],
             [tu("generate_investigation_report", {"summary": "Insisting on a conclusion without evidence."}, id="4")]]
    o = await Orchestrator(settings, llm=ScriptedLLM(steps)).investigate(AlertIn(**PHISH))
    gate = [t for t in o.traces if t.kind == "guard" and "Coverage gate" in t.output_summary]
    assert len(gate) == 1
    # second attempt passes the gate only if score is fresh; evidence gaps stay declared in the report either way
    assert o.report["missing_information"] and o.report["evidence_coverage"]["urls"] is False


async def test_model_ending_without_report_is_nudged_once(settings):
    llm = ScriptedLLM([[text("I think it's fine.")], [text("Still fine.")]])
    o = await Orchestrator(settings, llm=llm).investigate(AlertIn(**PHISH))
    assert o.termination_reason == "model_ended_without_report" and o.llm_calls == 2
    assert "not finished" in llm.calls[1]["messages"][-1]["content"]


async def test_tool_exception_does_not_terminate_investigation(settings, monkeypatch):
    from app.tools import domain_analysis
    monkeypatch.setattr(domain_analysis, "lookup_reputation", lambda d, s=None: (_ for _ in ()).throw(RuntimeError("provider down")))
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    failed = [t for t in o.traces if t.tool_name == "lookup_domain_reputation" and not t.success]
    assert failed and failed[0].retry_count == 1
    assert o.report["verdict"] == "malicious" and any("lookup_domain_reputation unavailable" in u for u in o.report["unavailable_checks"])


async def test_trace_arguments_are_redacted(settings):
    llm = ScriptedLLM([[tu("analyze_url_structure", {"url": URL}, id="1")], [text("x")], [text("x")]])
    o = await Orchestrator(settings, llm=llm).investigate(AlertIn(**PHISH))
    t = next(t for t in o.traces if t.tool_name == "analyze_url_structure")
    assert "http://" not in t.arguments["url"] and "[.]" in t.arguments["url"]


async def test_trace_callback_receives_every_trace_incrementally(settings):
    seen = []
    o = await Orchestrator(settings, llm=None, on_trace=lambda r: seen.append(r.step)).investigate(AlertIn(**PHISH))
    assert seen == [t.step for t in o.traces] and len(seen) > 5


async def test_trace_callback_failure_is_non_fatal(settings):
    def bad(_):
        raise RuntimeError("db locked")
    o = await Orchestrator(settings, llm=None, on_trace=bad).investigate(AlertIn(**PHISH))
    assert o.status == "completed"


def test_registry_schemas_valid_for_anthropic():
    for t in build_registry().anthropic_tools():
        assert t["name"] and t["description"] and t["input_schema"]["type"] == "object"


def test_registry_validation_errors():
    reg = build_registry()
    with pytest.raises(ToolValidationError):
        reg.validate("nope", {})
    with pytest.raises(ToolValidationError):
        reg.validate("analyze_url_structure", {})
    with pytest.raises(ToolValidationError):
        reg.validate("check_local_threat_intelligence", {"indicator": "x.com", "indicator_type": "bogus"})
    with pytest.raises(ToolValidationError):
        reg.validate("generate_investigation_report", {"summary": "short"})
    assert reg.validate("analyze_email_headers", None)
