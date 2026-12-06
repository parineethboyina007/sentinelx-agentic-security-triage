import json
import logging
import sqlite3

import pytest
from pydantic import ValidationError

from app import database
from app.agents.orchestrator import Orchestrator
from app.ai import llm_status
from app.ai.anthropic_client import AnthropicLLM, LLMError
from app.ai.schemas import AlertIn
from app.config import Settings
from app.models import AgentExecutionTrace, Investigation
from app.services import evaluation_service as ev
from app.services import investigation_service as svc
from tests.conftest import make_alert
from tests.fakes import ScriptedLLM, text, tu
from tests.test_agents import DOM, PHISH, URL, full_script

SECRET = "sk-ant-api03-SUPERSECRETVALUE"


@pytest.fixture(autouse=True)
def _reset_status():
    llm_status.reset()
    yield
    llm_status.reset()
    svc.set_llm_factory(None)


def dataset_item(item_id, which="primary"):
    s = Settings(_env_file=None)
    for it in ev.load_dataset(s, which)["alerts"]:
        if it["id"] == item_id:
            return it
    raise KeyError(item_id)


async def run_det(alert):
    s = Settings(_env_file=None)
    return await Orchestrator(s, llm=None).investigate(AlertIn(**alert), force_deterministic=True)


# ------------------------------------------------------------------ configuration
def test_config_validation_bounds():
    for bad in ({"max_iterations": 0}, {"max_iterations": 500}, {"max_execution_seconds": 0}, {"max_token_budget": 10}, {"tool_timeout_seconds": -1}):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, **bad)


def test_config_problems_never_leak_the_key():
    s = Settings(_env_file=None, anthropic_api_key=" not-a-real-key-123 ")
    probs = " ".join(s.config_problems())
    assert "sk-ant-" in probs and "whitespace" in probs and "not-a-real-key" not in probs
    assert s.llm_enabled and s.anthropic_key == "not-a-real-key-123"
    assert "not-a-real-key" not in repr(s)
    assert Settings(_env_file=None, anthropic_api_key="   ").llm_enabled is False
    assert Settings(_env_file=None, anthropic_api_key=SECRET).config_problems() == []


# ------------------------------------------------------------------ status endpoints
def test_status_not_configured(client):
    st = client.get("/api/status").json()
    assert st["claude"]["state"] == "not_configured" and st["claude"]["label"] == "Claude unavailable — deterministic mode"
    assert st["available_modes"] == ["deterministic_baseline"] and st["default_mode"] == "deterministic"
    assert st["integrations"]["live_external_integrations_configured"] is False
    assert st["integrations"]["local_threat_intelligence"]["live"] is False
    assert client.post("/api/status/verify").json()["verify"] == {"attempted": False}


def test_status_configured_verify_connected_then_error(client):
    svc.set_llm_factory(lambda s: ScriptedLLM([]))
    # a ScriptedLLM does not touch llm_status, so emulate the real client's recording
    st = client.get("/api/status").json()["claude"]
    assert st["state"] in ("not_configured", "configured_unverified")   # key itself is absent in test env
    llm_status.record_ok()
    llm_status.record_error("AuthenticationError")
    # error newer than ok -> error; settings still unconfigured -> not_configured wins (no key)
    assert client.get("/api/status").json()["claude"]["state"] == "not_configured"


def test_status_states_with_key(monkeypatch):
    from app.api.routes.status import build_status
    s = Settings(_env_file=None, anthropic_api_key=SECRET)
    assert build_status(s)["claude"]["state"] == "configured_unverified"
    llm_status.record_ok()
    assert build_status(s)["claude"]["state"] == "connected" and build_status(s)["claude"]["label"] == "Claude connected"
    llm_status.record_error("AuthenticationError")
    st = build_status(s)
    assert st["claude"]["state"] == "error" and any("rejected" in p for p in st["claude"]["problems"])
    assert SECRET not in json.dumps(st)
    assert "claude_assisted" in st["available_modes"]


# ------------------------------------------------------------------ Anthropic client wrapper
class FakeMessages:
    def __init__(self, outcomes):
        self.outcomes, self.calls = list(outcomes), []

    async def create(self, **kw):
        self.calls.append(kw)
        o = self.outcomes.pop(0)
        if isinstance(o, Exception):
            raise o
        return o


class FakeAnthropic:
    def __init__(self, outcomes):
        self.messages = FakeMessages(outcomes)


def fake_resp():
    from types import SimpleNamespace as NS
    return NS(content=[NS(type="text", text="OK")], stop_reason="end_turn", usage=NS(input_tokens=5, output_tokens=2), model="m")


async def test_client_retries_then_succeeds_and_records_status(settings):
    import anthropic, httpx
    err = anthropic.APIConnectionError(request=httpx.Request("POST", "https://x"))
    fa = FakeAnthropic([err, err, fake_resp()])
    llm = AnthropicLLM(settings, client=fa)
    r = await llm.create("sys", [{"role": "user", "content": "x"}], [])
    assert r.retries == 2 and r.input_tokens == 5 and llm_status.snapshot()["ok_calls"] == 1
    assert "tools" not in fa.messages.calls[0]          # empty tool list is omitted


async def test_client_bounded_retries_and_no_secret_leak(settings, caplog):
    fa = FakeAnthropic([RuntimeError(f"boom with key {SECRET}")] * 5)
    llm = AnthropicLLM(settings, client=fa)
    caplog.set_level(logging.DEBUG)
    with pytest.raises(LLMError) as ei:
        await llm.create("sys", [{"role": "user", "content": "x"}], [{"name": "t"}])
    assert SECRET not in str(ei.value) and SECRET not in caplog.text and len(fa.messages.calls) == 1   # non-retryable -> no retry
    assert llm_status.snapshot()["last_error_type"] == "RuntimeError"


async def test_client_retries_are_bounded(settings):
    import anthropic, httpx
    err = anthropic.APITimeoutError(request=httpx.Request("POST", "https://x"))
    fa = FakeAnthropic([err] * 10)
    with pytest.raises(LLMError):
        await AnthropicLLM(settings.model_copy(update={"llm_max_retries": 2}), client=fa).create("s", [], [])
    assert len(fa.messages.calls) == 3


# ------------------------------------------------------------------ tool schemas
def test_every_tool_schema_is_strict():
    from app.agents.registry import build_registry
    for t in build_registry().anthropic_tools():
        sch = t["input_schema"]
        assert sch["type"] == "object" and sch.get("additionalProperties") is False, t["name"]
        assert all(k in sch["properties"] for k in sch.get("required", []))
    names = {t["name"] for t in build_registry().anthropic_tools()}
    assert names == {"analyze_email_headers", "analyze_authentication_results", "extract_urls", "analyze_url_structure", "detect_lookalike_domain",
                     "check_local_threat_intelligence", "lookup_domain_reputation", "inspect_attachment_metadata", "calculate_risk_score",
                     "generate_investigation_report"}


# ------------------------------------------------------------------ modes, fallback, provenance
def test_resolve_mode_matrix(settings):
    d = svc.resolve_mode(settings, "auto")
    assert (d.use_llm, d.label) == (False, "deterministic_demo") and d.fallback_reason
    d = svc.resolve_mode(settings, "claude")
    assert (d.use_llm, d.label) == (False, "deterministic_fallback") and "requested but unavailable" in d.fallback_reason
    d = svc.resolve_mode(settings, "deterministic")
    assert (d.use_llm, d.label, d.fallback_reason) == (False, "deterministic_baseline", None)
    svc.set_llm_factory(lambda s: ScriptedLLM([]))
    assert svc.resolve_mode(settings, "auto").use_llm and svc.resolve_mode(settings, "claude").use_llm
    assert not svc.resolve_mode(settings, "deterministic").use_llm


def test_api_modes_and_fallback_notice_persisted(client, samples):
    r = client.post("/api/alerts/analyze?mode=claude", json=samples["missing-auth"]).json()
    assert r["mode"] == "deterministic_fallback" and r["requested_mode"] == "claude" and "unavailable" in r["fallback_reason"]
    d = client.get(f"/api/investigations/{r['investigation_id']}").json()
    assert d["mode"] == "deterministic_fallback" and d["model"] is None and d["fallback_reason"] and d["requested_mode"] == "claude"
    assert any("Claude was NOT used" in n for n in d["report"]["notes"]) and any("could not be honoured" in n for n in d["report"]["notes"])
    r2 = client.post("/api/alerts/analyze", json=samples["missing-auth"]).json()
    assert r2["mode"] == "deterministic_demo" and r2["fallback_reason"]
    r3 = client.post("/api/alerts/analyze?mode=deterministic", json=samples["missing-auth"]).json()
    assert r3["mode"] == "deterministic_baseline" and r3["fallback_reason"] is None
    assert client.post("/api/alerts/analyze?mode=bogus", json=samples["missing-auth"]).status_code == 422


def test_deterministic_mode_never_calls_llm_even_when_available(client, samples):
    llm = ScriptedLLM(full_script())
    svc.set_llm_factory(lambda s: llm)
    r = client.post("/api/alerts/analyze?mode=deterministic", json=samples["credential-phishing"]).json()
    assert llm.calls == [] and r["mode"] == "deterministic_baseline"
    d = client.get(f"/api/investigations/{r['investigation_id']}").json()
    assert d["llm_calls"] == 0 and d["input_tokens"] == 0


async def test_trace_origin_claude_vs_playbook(settings):
    o = await Orchestrator(settings, llm=ScriptedLLM(full_script())).investigate(AlertIn(**PHISH))
    tools = [t for t in o.traces if t.kind == "tool_call"]
    assert tools and all(t.initiated_by == "claude" for t in tools)
    assert all(t.initiated_by == "claude" for t in o.traces if t.kind == "llm_call")
    d = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    assert all(t.initiated_by == "deterministic_playbook" for t in d.traces if t.kind == "tool_call")


async def test_midrun_failure_falls_back_and_is_labelled(settings):
    steps = [[tu("analyze_email_headers", id="1")], LLMError("Provider error: APIConnectionError")]
    o = await Orchestrator(settings, llm=ScriptedLLM(steps)).investigate(AlertIn(**PHISH))
    assert o.mode == "agentic_llm" and o.llm_calls == 1 and o.status == "degraded" and o.termination_reason == "llm_unavailable"
    assert any(t.error == "fallback_to_deterministic" and t.initiated_by == "guardrail" for t in o.traces)
    pb = [t for t in o.traces if t.kind == "tool_call" and t.initiated_by == "deterministic_playbook"]
    assert pb and not any(t.tool_name == "analyze_email_headers" for t in pb)          # already-run tool not repeated
    assert o.report["evidence_coverage"]["urls"] is True and o.report["verdict"] == "malicious"
    assert any("became unavailable mid-run" in n for n in o.report["notes"])


async def test_first_call_failure_is_not_labelled_agentic(settings):
    o = await Orchestrator(settings, llm=ScriptedLLM([LLMError("Provider error: AuthenticationError")])).investigate(AlertIn(**PHISH))
    assert o.mode == "deterministic_fallback" and o.model is None and o.llm_calls == 0 and o.report["llm_used"] is False
    assert o.report["summary_source"] == "deterministic_template" and "Claude was NOT used" in " ".join(o.report["notes"])


# ------------------------------------------------------------------ guardrail events
async def codes_of(o):
    return {t.error for t in o.traces if t.kind == "guard" and t.error}


async def test_guard_events_iteration_budget_time(settings):
    o = await Orchestrator(settings.model_copy(update={"max_iterations": 2}), llm=ScriptedLLM([[tu("analyze_email_headers", id=str(i))] for i in range(5)])).investigate(AlertIn(**PHISH))
    assert {"max_iterations", "duplicate_call", "integration_status"} <= await codes_of(o)
    o = await Orchestrator(settings.model_copy(update={"max_token_budget": 100}), llm=ScriptedLLM(full_script())).investigate(AlertIn(**PHISH))
    assert "token_budget_exhausted" in await codes_of(o)
    o = await Orchestrator(settings.model_copy(update={"max_execution_seconds": -1.0}), llm=ScriptedLLM(full_script())).investigate(AlertIn(**PHISH))
    assert "max_execution_time" in await codes_of(o)


async def test_guard_events_malformed_and_unbound(settings):
    steps = [[tu("analyze_url_structure", {"url": 5}, id="1"), tu("lookup_domain_reputation", {"domain": "elsewhere.example"}, id="2")], [text("x")], [text("x")]]
    o = await Orchestrator(settings, llm=ScriptedLLM(steps)).investigate(AlertIn(**PHISH))
    assert {"malformed_tool_call", "unbound_argument"} <= await codes_of(o)
    assert all(t.initiated_by == "guardrail" for t in o.traces if t.kind == "guard")


async def test_tool_timeout_is_a_recorded_failure(settings, monkeypatch):
    import time as _t
    from app.tools import domain_analysis
    monkeypatch.setattr(domain_analysis, "lookup_reputation", lambda d, s=None: _t.sleep(0.5))
    o = await Orchestrator(settings.model_copy(update={"tool_timeout_seconds": 0.05}), llm=None).investigate(AlertIn(**PHISH))
    f = [t for t in o.traces if t.tool_name == "lookup_domain_reputation" and not t.success]
    assert f and f[0].error == "tool_timeout" and f[0].retry_count == 1
    assert o.report["verdict"] == "malicious"


async def test_unavailable_integrations_are_explicit(settings):
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    note = next(t for t in o.traces if t.error == "integration_status")
    assert "NOT configured" in note.output_summary and "SYNTHETIC" in note.output_summary and note.success
    assert any("VirusTotal" in n for n in o.report["notes"])


# ------------------------------------------------------------------ redaction
async def test_llm_request_events_hold_no_prompt_or_email_content(settings, caplog):
    caplog.set_level(logging.DEBUG)
    marker = "UNIQUE-EMAIL-MARKER-77"
    a = AlertIn(**{**PHISH, "body": PHISH["body"] + " " + marker, "sender_email": "victim.person@corp-example.com"})
    o = await Orchestrator(settings, llm=ScriptedLLM(full_script())).investigate(a)
    blob = json.dumps([t.model_dump(mode="json") for t in o.traces])
    assert marker not in blob and "victim.person@" not in blob and "http://paypa1" not in blob
    req = next(t for t in o.traces if t.kind == "llm_call").arguments["request"]
    assert req["content_stored"] is False and len(req["system_prompt_sha256"]) == 16 and "system" not in req and "messages_text" not in req
    assert marker not in caplog.text and "victim.person@" not in caplog.text and "SYSTEM:" not in caplog.text


async def test_llm_failure_trace_has_no_secret(settings, caplog):
    fa = FakeAnthropic([RuntimeError(f"auth failed for {SECRET}")])
    llm = AnthropicLLM(settings, client=fa)
    o = await Orchestrator(settings, llm=llm).investigate(AlertIn(**PHISH))
    assert SECRET not in json.dumps([t.model_dump(mode="json") for t in o.traces]) and SECRET not in json.dumps(o.report)


# ------------------------------------------------------------------ deterministic scoring stays authoritative
async def test_verdict_identical_with_and_without_claude(settings):
    a = AlertIn(**PHISH)
    agentic = await Orchestrator(settings, llm=ScriptedLLM(full_script())).investigate(a)
    det = await Orchestrator(settings, llm=None).investigate(a, force_deterministic=True)
    for k in ("verdict", "risk_score", "severity", "confidence"):
        assert agentic.report[k] == det.report[k], k


async def test_llm_narrative_contradicting_verdict_is_shown_separately(settings):
    steps = full_script()
    steps[2] = [tu("generate_investigation_report", {"summary": "Totally benign newsletter, no risk whatsoever."}, id="9")]
    o = await Orchestrator(settings, llm=ScriptedLLM(steps)).investigate(AlertIn(**PHISH))
    assert o.report["verdict"] == "malicious" and "benign" in o.report["llm_assessment"]["summary"]
    assert any("narrative was written by an LLM" in x for x in o.report["does_not_prove"])


# ------------------------------------------------------------------ report quality
async def test_ti_findings_deduplicated_but_domain_and_url_evidence_kept(settings):
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    inds = [i for sec in o.report["sections"]["threat_indicators"] for i in sec["indicators"]]
    keys = [(i["code"], i["evidence"], i["description"]) for i in inds]
    assert len(keys) == len(set(keys))
    assert {"ti_hit_domain", "ti_hit_url"} <= {i["code"] for i in inds}
    assert all(i["source_label"] == "local synthetic intelligence" for i in inds)


async def test_source_labels_and_unavailable_labelling(settings):
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    labels = {i["source_label"] for sec in o.report["sections"]["domain_intelligence"] for i in sec["indicators"]}
    assert labels <= {"mock provider (synthetic) · unavailable/unverified", "deterministic rule"} and labels
    assert all(u["label"] == "unavailable/unverified" for u in o.report["unavailable_checks_labeled"])


async def test_does_not_prove_section(settings):
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    dp = " ".join(o.report["does_not_prove"])
    assert "SYNTHETIC" in dp and "never visited" in dp and "heuristic" in dp
    benign = await Orchestrator(settings, llm=None).investigate(AlertIn(**{"alert_name": "ok", "sender_email": "alex@acme-corp.com", "subject": "hi", "body": "lunch?",
                                                                          "authentication_results": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}}))
    assert "does not show the message is legitimate" in " ".join(benign.report["does_not_prove"]) and "not that the message is safe" in " ".join(benign.report["does_not_prove"])


async def test_recommendations_remain_human_approval_only(settings):
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    acts = " ".join(o.report["recommended_actions"]).lower()
    assert "no automated action" in acts and "human-approved" in acts


# ------------------------------------------------------------------ evaluation
def _fake_outcome(verdict, mode="deterministic_baseline", status="completed"):
    from app.agents.orchestrator import Outcome
    return Outcome("i", mode, None, status, "completed", {"verdict": verdict, "risk_score": 50, "evidence_coverage": {"content": True, "authentication": False, "urls": None}},
                   [], input_tokens=100, output_tokens=50, cost_usd=0.001, latency_ms=10.0, tool_calls=4, tool_failures=1)


def test_metrics_calculation_is_exact():
    items = [{"id": str(i), "category": "c1" if i < 4 else "c2", "label": l} for i, l in enumerate(["malicious", "malicious", "benign", "benign", "malicious", "benign"])]
    outs = [_fake_outcome(v) for v in ("malicious", "benign", "suspicious", "benign", "insufficient_evidence", "insufficient_evidence")]
    m = ev.compute_metrics(items, outs)
    assert (m["tp"], m["fn"], m["fp"], m["tn"]) == (1, 2, 1, 2)
    assert m["accuracy"] == round(3 / 6, 4) and m["precision"] == 0.5 and m["recall"] == round(1 / 3, 4) and m["f1"] == 0.4
    assert m["false_positive_rate"] == round(1 / 3, 4) and m["false_negative_rate"] == round(2 / 3, 4)
    assert m["abstentions"] == 2 and m["tool_call_success_rate"] == 0.75 and m["avg_evidence_coverage"] == 0.5
    assert m["tokens"]["total"] == 900 and m["estimated_cost_usd_total"] == 0.006
    assert m["by_category"]["c1"]["n"] == 4 and m["by_category"]["c2"]["accuracy"] == 0.5


def test_evaluation_persists_and_datasets_are_separate(client):
    assert client.post("/api/evaluate", json={"configs": ["deterministic_baseline"], "dataset": "holdout"}).status_code == 202
    assert client.post("/api/evaluate", json={"configs": ["deterministic_baseline"], "dataset": "nope"}).status_code == 422
    ho = client.get("/api/evaluate/latest?dataset=holdout").json()
    pr = client.get("/api/evaluate/latest?dataset=primary").json()
    assert ho["runs"]["deterministic_baseline"]["metrics"]["n"] == 30 and pr["runs"]["deterministic_baseline"] is None
    assert ho["claude_configured"] is False and "synthetic" in ho["dataset"]["warning"].lower()
    stats = client.get("/api/dashboard/stats").json()["latest_evaluation"]
    assert stats["dataset"] == "sentinelx-synthetic-holdout-v1"


def test_agentic_eval_skipped_with_clear_message_without_key(client):
    r = client.post("/api/evaluate", json={"configs": ["agentic_llm"]}).json()["runs"][0]
    assert r["status"] == "skipped" and "NOT run" in r["notes"] and "ANTHROPIC_API_KEY" in r["notes"]


# ------------------------------------------------------------------ BEC / malicious-URL regressions (the five original false negatives)
@pytest.mark.parametrize("item_id", ["EV-036", "EV-051", "EV-111", "EV-047", "EV-082"])
async def test_original_false_negatives_now_flagged_with_explainable_signals(item_id):
    it = dataset_item(item_id)
    assert it["label"] == "malicious"
    o = await run_det(it["alert"])
    assert o.report["verdict"] in ("suspicious", "malicious")
    top = {b["code"] for b in o.report["risk_breakdown"] if b["effective_weight"] > 0}
    assert top & {"bec_task_probe", "payroll_change_request", "corr_opaque_link_abused_tld_sender"}


async def test_bec_auth_pass_does_not_offset_content_signal():
    o = await run_det(dataset_item("EV-036")["alert"])
    assert any("NOT applied" in n for n in o.report["scoring_notes"])
    assert o.report["evidence_coverage"]["authentication"] is True


@pytest.mark.parametrize("alert", [
    dict(alert_name="b", sender_email="news@freshbrews-coffee.com", subject="Hi", body="Read https://bit.ly/abc123", urls=["https://bit.ly/abc123"],
         authentication_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"}),
    dict(alert_name="b", sender_email="sam@gmail.com", subject="Favor?", body="Could you do me a favor and water my plants?",
         authentication_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"}),
    dict(alert_name="b", sender_email="billing@cloudmetrics.io", subject="Invoice", body="Payment is due via the usual bank transfer to the account on file.",
         authentication_results={"spf": "pass", "dkim": "pass", "dmarc": "pass"}),
])
async def test_false_positive_guards_for_new_rules(alert):
    o = await run_det(alert)
    assert o.report["verdict"] in ("benign", "insufficient_evidence"), o.report["risk_breakdown"]


async def test_known_limitation_benign_probe_wording_is_flagged():
    """Documents a KNOWN false-positive trade-off of the BEC-probe rule (see README, holdout set)."""
    it = dataset_item("HO-015", "holdout")
    o = await run_det(it["alert"])
    assert it["label"] == "benign" and o.report["verdict"] == "suspicious"


def test_sender_tld_signal_applies_to_sender_not_only_urls():
    from app.tools.email_analysis import analyze_email_content
    r = analyze_email_content(make_alert(sender_email="x@hr-portal.work"))
    assert "sender_suspicious_tld" in {s.code for s in r.signals}
    assert "sender_suspicious_tld" not in {s.code for s in analyze_email_content(make_alert(sender_email="x@hr-portal.com")).signals}


# ------------------------------------------------------------------ persistence / migration
def test_traces_persist_origin_and_no_raw_body(client, samples):
    alert = dict(samples["bec-wire"])
    iid = client.post("/api/alerts/analyze", json=alert).json()["investigation_id"]
    t = client.get(f"/api/investigations/{iid}/traces").json()
    assert t["totals"]["playbook_initiated"] > 0 and t["totals"]["claude_initiated"] == 0
    assert all("initiated_by" in x for x in t["traces"])
    with database.SessionLocal() as db:
        assert db.query(AgentExecutionTrace).filter(AgentExecutionTrace.initiated_by == "guardrail").count() >= 1
        assert alert["body"][:40] not in json.dumps(db.get(Investigation, iid).report)


def test_migration_adds_columns_to_existing_database(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE investigations (id VARCHAR(32) PRIMARY KEY, alert_id VARCHAR(32), status VARCHAR(20))")
    con.execute("CREATE TABLE agent_execution_traces (trace_id VARCHAR(32) PRIMARY KEY, investigation_id VARCHAR(32), step INTEGER)")
    con.commit(); con.close()
    database.configure_database(f"sqlite:///{path}")
    database.init_db()
    cols = {r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(investigations)")}
    tcols = {r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(agent_execution_traces)")}
    assert {"requested_mode", "fallback_reason"} <= cols and "initiated_by" in tcols
    database.init_db()   # idempotent


async def test_guard_detail_is_in_the_persisted_trace_not_patched_afterwards(settings):
    seen = []
    steps = [[tu("analyze_url_structure", {"url": 5}, id="1")], [text("x")], [text("x")]]
    o = await Orchestrator(settings, llm=ScriptedLLM(steps), on_trace=lambda r: seen.append(r.model_copy())).investigate(AlertIn(**PHISH))
    g = next(t for t in seen if t.error == "malformed_tool_call")
    assert "Invalid arguments" in g.output_summary and g.error == "malformed_tool_call"
    assert [t.model_dump() for t in seen] == [t.model_dump() for t in o.traces]   # persisted == in-memory


async def test_supporting_evidence_has_no_duplicate_lines(settings):
    o = await Orchestrator(settings, llm=None).investigate(AlertIn(**PHISH))
    sup = o.report["supporting_evidence"]
    assert len(sup) == len(set(sup))
    ti = [x for x in sup if "synthetic intel match" in x.lower()]
    assert len(ti) == 2          # one domain hit + one URL hit: distinct evidence is preserved
