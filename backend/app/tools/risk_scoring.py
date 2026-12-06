"""Transparent, deterministic risk scoring. The LLM never sets score/severity/verdict.

Score        = capped, diminishing sum of signal weights (see `score_signals`).
Severity     = fixed score bands.
Verdict      = fixed score thresholds + evidence-sufficiency gate.
Confidence   = evidence coverage (how much of the applicable evidence was actually examined);
               it is independent of the score.
"""
from __future__ import annotations

from collections import defaultdict

from app.ai.schemas import RiskAssessment, Severity, Signal, Verdict

COVERAGE_WEIGHTS = {"content": 0.25, "authentication": 0.25, "urls": 0.20, "attachments": 0.10, "threat_intel": 0.15, "reputation": 0.05}
MALICIOUS_THRESHOLD = 70
SUSPICIOUS_THRESHOLD = 35
TI_FLOOR = 70
MAX_BENIGN_REDUCTION = 25
# Content-based BEC signals: authentication / reputation says nothing about intent (e.g. a compromised legitimate
# account passes SPF/DKIM/DMARC), so benign offsets are NOT applied against them.
BEC_CODES = {"bec_task_probe", "payroll_change_request", "payment_request_pressure"}
OPAQUE_LINK_CODES = {"url_shortener", "url_ip_host", "url_punycode"}


def correlation_signals(signals: list[Signal]) -> list[Signal]:
    """Explicit, listed cross-signal rules (visible in the breakdown as `corr_*`)."""
    codes = {s.code for s in signals}
    out: list[Signal] = []
    if codes & OPAQUE_LINK_CODES and "sender_suspicious_tld" in codes:
        out.append(Signal(code="corr_opaque_link_abused_tld_sender", category="url", weight=15, evidence="opaque link + abused-TLD sender",
                          description="Correlation: opaque/obfuscated link sent from a domain on a frequently abused TLD"))
    return out


def score_signals(signals: list[Signal]) -> tuple[int, list[dict], list[str]]:
    """Return (score, breakdown). Repeated signals of one code count 100%, 50%, 50% (max 2 extra)."""
    by_code: dict[str, list[Signal]] = defaultdict(list)
    seen = set()
    for s in signals:
        k = (s.code, s.evidence)
        if k in seen:
            continue
        seen.add(k)
        by_code[s.code].append(s)
    breakdown, pos, neg = [], 0.0, 0.0
    for code, group in by_code.items():
        w = group[0].weight
        eff = w * (1 + 0.5 * min(len(group) - 1, 2))
        breakdown.append({"code": code, "base_weight": w, "occurrences": len(group), "effective_weight": round(eff, 1),
                          "category": group[0].category, "source": group[0].source})
        if eff >= 0:
            pos += eff
        else:
            neg += eff
    has_ti = any(s.category == "threat_intel" and s.weight >= 60 for s in signals)
    notes: list[str] = []
    has_bec = any(s.code in BEC_CODES for s in signals)
    if has_ti:
        neg = 0.0
    elif has_bec and neg:
        neg = 0.0
        notes.append("Benign offsets (e.g. authentication pass) were NOT applied because a content-based BEC signal is present.")
    else:
        neg = max(neg, -MAX_BENIGN_REDUCTION)
    score = int(round(max(0.0, min(100.0, pos + neg))))
    if has_ti:
        score = max(score, TI_FLOOR)
    breakdown.sort(key=lambda b: -abs(b["effective_weight"]))
    return score, breakdown, notes


def severity_for(score: int) -> Severity:
    if score >= 85:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 45:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Informational"


def coverage_fraction(coverage: dict[str, bool | None]) -> float:
    applicable = {k: w for k, w in COVERAGE_WEIGHTS.items() if coverage.get(k) is not None}
    total = sum(applicable.values()) or 1.0
    return sum(w for k, w in applicable.items() if coverage.get(k)) / total


def assess(signals: list[Signal], coverage: dict[str, bool | None], missing: list[str]) -> RiskAssessment:
    signals = list(signals) + correlation_signals(signals)
    score, breakdown, notes = score_signals(signals)
    frac = coverage_fraction(coverage)
    cats = {s.category for s in signals if s.weight > 0}
    confidence = 0.30 + 0.65 * frac
    if score >= MALICIOUS_THRESHOLD and len(cats) >= 2:
        confidence += 0.05
    confidence = round(min(confidence, 0.97), 2)

    unexamined = [k for k, v in coverage.items() if v is False]
    no_corroboration = (not coverage.get("authentication")) and not coverage.get("urls") and not coverage.get("attachments")
    verdict: Verdict
    if score >= MALICIOUS_THRESHOLD:
        verdict = "malicious"
    elif score >= SUSPICIOUS_THRESHOLD:
        verdict = "suspicious"
    elif frac < 0.6 or no_corroboration or unexamined:
        verdict = "insufficient_evidence"
    else:
        verdict = "benign"

    # identical findings (same code + evidence) are reported once; distinct evidence (e.g. domain vs URL hit) is kept
    uniq: dict[tuple, Signal] = {}
    for sg in signals:
        uniq.setdefault((sg.code, sg.evidence), sg)
    positives = sorted([s for s in uniq.values() if s.weight > 0], key=lambda s: -s.weight)
    negatives = [s for s in uniq.values() if s.weight < 0]
    supporting = [f"[{s.source}{'' if s.verified else ', unverified'}] {s.description}" for s in positives]
    contradicting = [f"[{s.source}] {s.description}" for s in negatives]
    all_missing = list(dict.fromkeys(missing + [f"Check not performed: {k}" for k in unexamined]))
    basis = (f"{round(frac * 100)}% of applicable evidence examined "
             f"({', '.join(k for k, v in coverage.items() if v) or 'none'}); "
             f"not examined: {', '.join(unexamined) or 'none'}")
    return RiskAssessment(risk_score=score, severity=severity_for(score), verdict=verdict, confidence=confidence,
                          confidence_basis=basis, signals=signals, supporting=supporting, contradicting=contradicting,
                          missing=all_missing, coverage=coverage, breakdown=breakdown, notes=notes)


def recommended_actions(verdict: Verdict, signals: list[Signal]) -> list[str]:
    """Deterministic recommendations for HUMAN responders. Nothing here is executed automatically."""
    codes = {s.code for s in signals}
    acts: list[str] = []
    if verdict == "malicious":
        acts += ["Escalate to the incident-response team for review (no automated action was taken).",
                 "Consider (human-approved) quarantine/removal of the message from affected mailboxes.",
                 "Consider (human-approved) blocking the sender and associated domains/URLs at the gateway and proxy."]
    elif verdict == "suspicious":
        acts += ["Have an analyst review the message before any user interaction with links or attachments.",
                 "Advise the recipient not to click links, open attachments or reply until verified."]
    elif verdict == "insufficient_evidence":
        acts += ["Collect the missing evidence listed below (e.g. full headers, authentication results) and re-run the investigation.",
                 "Treat the message with caution until more evidence is available."]
    else:
        acts += ["No malicious indicators found in the examined evidence; standard monitoring applies."]
    if any(c.startswith("ti_hit") for c in codes):
        acts.append("Search mail and proxy logs for other recipients/clicks involving the matched indicators.")
    if "credential_request" in codes or any(c.startswith("url_lookalike") for c in codes):
        acts.append("If the recipient interacted with any link, reset credentials and review sign-in activity (human decision).")
    if "payment_request_pressure" in codes:
        acts.append("Verify any payment/bank-detail change via a known-good out-of-band channel before acting.")
    if any(c.startswith("attachment_") for c in codes):
        acts.append("Submit attachments to a sandbox for detonation; do not open them on a workstation.")
    return acts
