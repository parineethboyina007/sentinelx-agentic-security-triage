from app.ai.schemas import Signal
from app.tools import risk_scoring as rs

FULL = {"content": True, "authentication": True, "urls": True, "attachments": None, "threat_intel": True, "reputation": True}


def sig(code, w, cat="email", **kw):
    return Signal(code=code, description=code, weight=w, category=cat, evidence=kw.pop("evidence", code), **kw)


def test_score_bounds():
    assert rs.assess([], FULL, []).risk_score == 0
    assert rs.assess([sig(f"s{i}", 40) for i in range(10)], FULL, []).risk_score == 100


def test_negative_signals_capped_and_not_below_zero():
    a = rs.assess([sig("a", -12), sig("b", -12), sig("c", -12), sig("d", -12)], FULL, [])
    assert a.risk_score == 0
    a = rs.assess([sig("x", 40), sig("a", -100)], FULL, [])
    assert a.risk_score == 40 - rs.MAX_BENIGN_REDUCTION


def test_ti_hit_floor_and_not_reduced_by_auth_pass():
    a = rs.assess([sig("ti_hit_domain", 60, "threat_intel", source="local_synthetic_intel"), sig("auth_all_pass", -12, "authentication")], FULL, [])
    assert a.risk_score >= rs.TI_FLOOR and a.verdict == "malicious"


def test_severity_bands():
    assert [rs.severity_for(s) for s in (0, 19, 20, 44, 45, 69, 70, 84, 85, 100)] == [
        "Informational", "Informational", "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


def test_verdict_thresholds():
    assert rs.assess([sig("a", 36)], FULL, []).verdict == "suspicious"
    assert rs.assess([sig("a", 34)], FULL, []).verdict == "benign"
    assert rs.assess([sig("a", 70)], FULL, []).verdict == "malicious"


def test_insufficient_evidence_when_nothing_corroborates():
    cov = {"content": True, "authentication": False, "urls": None, "attachments": None, "threat_intel": True, "reputation": None}
    a = rs.assess([], cov, ["auth missing"])
    assert a.verdict == "insufficient_evidence" and "auth missing" in a.missing


def test_insufficient_when_applicable_check_unexamined():
    cov = dict(FULL, urls=False)
    a = rs.assess([], cov, [])
    assert a.verdict == "insufficient_evidence" and any("urls" in m for m in a.missing)


def test_confidence_independent_from_score_and_driven_by_coverage():
    hi = rs.assess([sig("a", 50)], FULL, [])
    lo = rs.assess([sig("a", 50)], dict(FULL, authentication=False, urls=False), [])
    assert hi.risk_score == lo.risk_score and hi.confidence > lo.confidence


def test_repeated_signal_diminishing():
    s = [sig("url_ip_host", 25, "url", evidence=f"u{i}") for i in range(5)]
    assert rs.assess(s, FULL, []).risk_score == 50  # 25 * (1 + 0.5*2)


def test_duplicate_identical_signal_counted_once():
    assert rs.assess([sig("a", 20), sig("a", 20)], FULL, []).risk_score == 20


def test_supporting_and_contradicting_labelled_with_source():
    a = rs.assess([sig("a", 20, source="mock_provider", verified=False), sig("b", -5)], FULL, [])
    assert "mock_provider" in a.supporting[0] and "unverified" in a.supporting[0] and a.contradicting


def test_recommendations_are_human_gated():
    acts = " ".join(rs.recommended_actions("malicious", [sig("ti_hit_domain", 60)]))
    assert "human" in acts.lower() or "analyst" in acts.lower()
    assert "automatically" not in acts.lower() or "no automated action" in acts.lower()
