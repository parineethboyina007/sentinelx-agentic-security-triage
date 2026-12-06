import json

import pytest

from app import database
from app.models import AgentExecutionTrace, ApplicationMetrics, Investigation, InvestigationEvidence, SecurityAlert
from app.services import investigation_service
from tests.fakes import ScriptedLLM, text, tu


def analyze(client, alert):
    r = client.post("/api/alerts/analyze", json=alert)
    assert r.status_code == 202, r.text
    return r.json()["investigation_id"]


def test_health_reports_deterministic_mode_without_key(client):
    h = client.get("/api/health").json()
    assert h["status"] == "ok" and h["llm"]["configured"] is False and h["llm"]["mode"] == "deterministic_demo"
    assert h["integrations"]["virustotal"].startswith("disabled")


def test_analyze_and_fetch_investigation(client, samples):
    r = client.post("/api/alerts/analyze", json=samples["credential-phishing"])
    assert r.status_code == 202 and r.json()["mode"] == "deterministic_demo" and "NOT used" in r.json()["message"]
    iid = r.json()["investigation_id"]
    d = client.get(f"/api/investigations/{iid}").json()
    assert d["status"] == "completed" and d["verdict"] == "malicious" and d["severity"] in ("High", "Critical")
    assert 0 <= d["risk_score"] <= 100 and 0 <= d["confidence"] <= 1
    assert d["report"]["sections"]["threat_indicators"] and d["evidence"]
    assert d["alert"]["raw_body_stored"] is False


def test_all_samples_produce_expected_verdict_classes(client, samples):
    expected = {"credential-phishing": {"malicious"}, "lookalike-domain": {"malicious"}, "shortened-url": {"suspicious", "malicious"},
                "benign-newsletter": {"benign"}, "bec-wire": {"suspicious", "malicious"}, "malicious-attachment": {"malicious"},
                "legit-corporate": {"benign"}, "missing-auth": {"insufficient_evidence"}}
    for k, alert in samples.items():
        d = client.get(f"/api/investigations/{analyze(client, alert)}").json()
        assert d["verdict"] in expected[k], (k, d["verdict"], d["risk_score"])


def test_missing_auth_sample_states_it_could_not_verify(client, samples):
    d = client.get(f"/api/investigations/{analyze(client, samples['missing-auth'])}").json()
    assert any("not provided" in m.lower() for m in d["report"]["missing_information"])
    assert d["report"]["evidence_coverage"]["authentication"] is False


def test_raw_body_never_persisted(client, samples):
    alert = dict(samples["credential-phishing"])
    marker = "UNIQUE-BODY-MARKER-12345"
    alert["body"] += " " + marker
    iid = analyze(client, alert)
    with database.SessionLocal() as db:
        a = db.query(SecurityAlert).one()
        blob = json.dumps({c.name: str(getattr(a, c.name)) for c in a.__table__.columns})
        inv = db.get(Investigation, iid)
        traces = " ".join(f"{t.arguments} {t.output_summary}" for t in db.query(AgentExecutionTrace))
        assert marker not in blob and marker not in json.dumps(inv.report) and marker not in traces
        assert len(a.body_sha256) == 64 and a.body_length == len(alert["body"])


def test_traces_endpoint_and_persistence(client, samples):
    iid = analyze(client, samples["bec-wire"])
    t = client.get(f"/api/investigations/{iid}/traces").json()
    assert t["totals"]["tool_calls"] >= 4 and t["totals"]["llm_calls"] == 0
    steps = [x["step"] for x in t["traces"]]
    assert steps == sorted(steps) and all(x["duration_ms"] >= 0 for x in t["traces"])
    with database.SessionLocal() as db:
        assert db.query(InvestigationEvidence).filter_by(investigation_id=iid).count() > 0
        assert db.query(ApplicationMetrics).filter_by(investigation_id=iid, name="latency_ms").count() == 1


def test_list_filters_and_search(client, samples):
    for k in ("credential-phishing", "benign-newsletter", "bec-wire"):
        analyze(client, samples[k])
    allr = client.get("/api/investigations").json()
    assert allr["total"] == 3
    assert client.get("/api/investigations?verdict=benign").json()["total"] == 1
    assert client.get("/api/investigations?severity=Informational").json()["total"] == 1
    assert client.get("/api/investigations?q=newsletter").json()["total"] == 1
    assert client.get("/api/investigations?q=freshbrews").json()["total"] == 1
    assert client.get("/api/investigations?limit=1").json()["items"].__len__() == 1
    assert client.get("/api/investigations?limit=0").status_code == 422


def test_404s(client):
    assert client.get("/api/investigations/doesnotexist").status_code == 404
    assert client.get("/api/investigations/doesnotexist/traces").status_code == 404


@pytest.mark.parametrize("patch", [{"sender_email": "not-an-email"}, {"alert_name": ""}, {"urls": ["http://a.com"] * 30}, {"body": "x" * 20_001},
                                   {"urls": ["http://a.com/" + "x" * 3000]}, {"attachments": [{"filename": "a.exe", "sha256": "zz"}]}, {"unknown_field": 1} if False else {"subject": "s" * 501}])
def test_input_validation_rejects_malformed(client, samples, patch):
    alert = {**samples["missing-auth"], **patch}
    assert client.post("/api/alerts/analyze", json=alert).status_code == 422


def test_request_size_limit(client):
    r = client.post("/api/alerts/analyze", content=b"x" * (300 * 1024), headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_dashboard_stats_and_metrics_come_from_db(client, samples):
    s0 = client.get("/api/dashboard/stats").json()
    assert s0["total_investigations"] == 0 and s0["avg_latency_ms"] is None and s0["latest_evaluation"] is None
    for k in ("credential-phishing", "benign-newsletter", "missing-auth"):
        analyze(client, samples[k])
    s = client.get("/api/dashboard/stats").json()
    assert s["total_investigations"] == 3 and s["malicious"] == 1 and s["benign"] == 1 and s["insufficient_evidence"] == 1
    assert len(s["trend"]) == 14 and sum(d["total"] for d in s["trend"]) == 3 and len(s["recent"]) == 3
    m = client.get("/api/dashboard/metrics").json()["by_mode"]["deterministic_demo"]
    assert m["investigations"] == 3 and m["completion_rate"] == 1.0 and m["tokens"]["input"] == 0 and m["tool_call_success_rate"] == 1.0


def test_evaluation_deterministic_runs_and_agentic_skipped_without_key(client):
    r = client.post("/api/evaluate", json={})
    assert r.status_code == 202
    runs = {x["config"]: x for x in r.json()["runs"]}
    assert runs["agentic_llm"]["status"] == "skipped" and "NOT run" in runs["agentic_llm"]["notes"]
    latest = client.get("/api/evaluate/latest").json()
    base = latest["runs"]["deterministic_baseline"]
    assert base["status"] == "completed" and base["dataset_size"] >= 100
    m = base["metrics"]
    assert m["n"] == base["dataset_size"] and m["tp"] + m["fp"] + m["tn"] + m["fn"] == m["n"]
    assert 0 <= m["precision"] <= 1 and 0 <= m["recall"] <= 1 and m["tokens"]["total"] == 0
    assert latest["runs"]["agentic_llm"]["metrics"] is None   # nothing fabricated
    stats = client.get("/api/dashboard/stats").json()["latest_evaluation"]
    assert stats["precision"] == m["precision"] and stats["config"] == "deterministic_baseline"


def test_evaluate_validation(client):
    assert client.post("/api/evaluate", json={"configs": ["bogus"]}).status_code == 422
    assert client.post("/api/evaluate", json={"configs": []}).status_code == 422
    assert client.post("/api/evaluate", json={"limit": 0}).status_code == 422


def test_evaluation_with_agentic_llm_uses_scripted_model(client):
    def factory(settings):
        class Quick(ScriptedLLM):
            async def create(self, system, messages, tools, max_tokens=None):
                # a cheap "agent": finishes immediately -> degraded runs, measured honestly
                return await ScriptedLLM([[text("no tools needed")]]).create(system, messages, tools)
        return Quick([])
    investigation_service.set_llm_factory(factory)
    try:
        r = client.post("/api/evaluate", json={"configs": ["agentic_llm"], "limit": 5})
        assert r.json()["runs"][0]["status"] == "running"
        run = client.get("/api/evaluate/latest").json()["runs"]["agentic_llm"]
        assert run["status"] == "completed" and run["metrics"]["n"] == 5 and run["metrics"]["tokens"]["total"] > 0
        assert run["metrics"]["investigation_completion_rate"] == 0.0   # model never produced a report
    finally:
        investigation_service.set_llm_factory(None)


def test_api_agentic_mode_with_injected_llm(client, samples):
    alert = {k: v for k, v in samples["credential-phishing"].items()}
    alert["reply_to"] = None
    dom, url = "paypa1-secure-login.top", "hxxp://paypa1-secure-login[.]top/signin/verify"
    steps = [[tu("analyze_email_headers", id="1"), tu("analyze_authentication_results", id="2"), tu("analyze_url_structure", {"url": url}, id="3"),
              tu("lookup_domain_reputation", {"domain": dom}, id="4"), tu("check_local_threat_intelligence", {"indicator": dom}, id="5"),
              tu("check_local_threat_intelligence", {"indicator": url, "indicator_type": "url"}, id="6")],
             [tu("calculate_risk_score", id="7")],
             [tu("generate_investigation_report", {"summary": "Phishing via lookalike domain; synthetic intel match."}, id="8")]]
    investigation_service.set_llm_factory(lambda s: ScriptedLLM(steps))
    try:
        r = client.post("/api/alerts/analyze", json=alert)
        assert r.json()["mode"] == "agentic_llm"
        d = client.get(f"/api/investigations/{r.json()['investigation_id']}").json()
        assert d["mode"] == "agentic_llm" and d["model"] == "fake-model-for-tests" and d["llm_calls"] == 3 and d["input_tokens"] == 300
        assert d["report"]["summary_source"] == "llm" and d["verdict"] == "malicious"
        t = client.get(f"/api/investigations/{d['id']}/traces").json()
        assert t["totals"]["llm_calls"] == 3 and t["totals"]["input_tokens"] == 300 and t["totals"]["cost_usd"] > 0
    finally:
        investigation_service.set_llm_factory(None)


def test_background_crash_marks_investigation_failed(client, samples, monkeypatch):
    from app.agents import orchestrator

    async def boom(*a, **k):
        raise RuntimeError("kaboom")
    monkeypatch.setattr(orchestrator.Orchestrator, "investigate", boom)
    iid = analyze(client, samples["missing-auth"])
    d = client.get(f"/api/investigations/{iid}").json()
    assert d["status"] == "failed" and d["error"] == "RuntimeError"
