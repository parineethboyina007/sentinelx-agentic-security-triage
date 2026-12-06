"""Report-quality helpers: human source labels, indicator de-duplication, and 'what this result does not prove'."""
from __future__ import annotations

from app.ai.schemas import RiskAssessment, Signal

SOURCE_LABELS = {
    "local_synthetic_intel": "local synthetic intelligence",
    "mock_provider": "mock provider (synthetic)",
    "external_provider": "external provider",
    "deterministic_rule": "deterministic rule",
}


def source_label(sig: Signal) -> str:
    base = SOURCE_LABELS.get(sig.source, sig.source)
    return base if sig.verified else f"{base} · unavailable/unverified"


def dedupe_indicators(groups: list[list[dict]]) -> list[list[dict]]:
    """Remove identical indicators repeated across tool calls (same code + evidence + description).
    Distinct evidence (e.g. a domain hit vs a URL hit) has a different code/evidence and is kept."""
    seen: set[tuple] = set()
    out = []
    for g in groups:
        kept = []
        for ind in g:
            k = (ind["code"], ind["evidence"], ind["description"])
            if k in seen:
                continue
            seen.add(k)
            kept.append(ind)
        out.append(kept)
    return out


def limits_of_result(a: RiskAssessment, alert_has_urls: bool, alert_has_attachments: bool, llm_narrative: bool) -> list[str]:
    codes = {s.code for s in a.signals}
    srcs = {s.source for s in a.signals}
    n = ["This is an automated triage heuristic. It does not establish attacker identity, intent, or real-world impact."]
    if any(c.startswith("ti_hit") for c in codes):
        n.append("A match in the local SYNTHETIC intelligence set is demonstration data; it does not show the indicator is malicious in the real world.")
    else:
        n.append("No local-intelligence match is not evidence of safety: the dataset is small, synthetic and not live.")
    if "auth_all_pass" in codes:
        n.append("Passing SPF/DKIM/DMARC shows the sending infrastructure was authorised; it does not show the message is legitimate "
                 "(attacker-owned domains and compromised accounts also pass).")
    if not a.coverage.get("authentication"):
        n.append("Authentication results were missing or incomplete, so sender authenticity is unverified.")
    if alert_has_urls:
        n.append("URL destinations were never visited, resolved or rendered; page content, redirects and shortened-link targets are unknown.")
    if alert_has_attachments:
        n.append("Attachments were never opened or sandboxed; only metadata was assessed.")
    if "mock_provider" in srcs or any(s.code.startswith("mock_reputation") for s in a.signals):
        n.append("Reputation values come from a mock provider with fabricated data and carry no real-world weight.")
    n.append("Lookalike, TLD and phrase rules are heuristics and can flag legitimate mail (or miss novel attacks).")
    if a.verdict == "benign":
        n.append("A benign verdict means no indicators were found in the evidence examined, not that the message is safe.")
    if a.verdict == "insufficient_evidence":
        n.append("This verdict is an abstention, not a judgement that the message is harmless.")
    if llm_narrative:
        n.append("The narrative was written by an LLM; the system does not verify it against the evidence. Score, severity and verdict come only from deterministic rules.")
    return n
