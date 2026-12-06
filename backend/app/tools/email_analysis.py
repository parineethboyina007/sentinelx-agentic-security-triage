"""Email content heuristics and authentication-result analysis."""
from __future__ import annotations

import re

from app.ai.schemas import AlertIn, Signal, ToolResult
from app.tools.domain_analysis import BRAND_DOMAINS, BRANDS, FREE_MAIL, SUSPICIOUS_TLDS, registered_domain
from app.tools.url_analysis import extract_urls_from_text
from app.utils.security import defang_url, detect_prompt_injection, redact_email

URGENCY = ["urgent", "immediately", "within 24 hours", "within 48 hours", "act now", "final notice", "account suspended",
           "will be suspended", "will be closed", "expires today", "last warning", "asap", "right away", "action required", "failure to"]
CREDENTIAL = ["password", "verify your account", "verify your identity", "confirm your identity", "sign in", "log in", "login",
              "credentials", "security code", "one-time code", "ssn", "social security", "update your payment", "validate your account"]
PAYMENT = ["wire transfer", "gift card", "change bank", "new bank details", "update bank", "payment instructions", "remittance",
           "invoice attached", "outstanding invoice", "overdue payment", "transfer funds", "bitcoin", "crypto", "direct deposit"]
SECRECY = ["confidential", "do not discuss", "keep this between us", "don't tell", "do not tell", "i am in a meeting", "can't talk", "cannot talk", "only email"]
EXEC_TITLES = ["ceo", "cfo", "chief executive", "chief financial", "president", "director", "managing director", "vp ", "vice president"]


# BEC "availability probe" openers: a short message that asks for a reply/favor without any specifics.
BEC_PROBE_CUES = ["are you at your desk", "are you available", "are you in the office", "quick favor", "need a favor", "do me a favor",
                  "take care of something", "handle something for me", "check something for me", "i'll explain once", "i will explain once",
                  "let me know as soon as you see this", "reply as soon as you see", "reply when you see this", "need you to take care"]
# Payroll / supplier bank-detail change requests (payment diversion), independent of urgency.
PAYMENT_CHANGE_RES = [
    re.compile(r"(?i)\b(update|change|switch|redirect|modify)\b.{0,40}\b(direct deposit|paycheck|payroll|bank (account|details|information))"),
    re.compile(r"(?i)\b(our|my|the) (bank|account) (details|information) (have|has) (changed|been updated)"),
    re.compile(r"(?i)\bnew (bank|account) (details|number|information)\b"),
]


def _count(text: str, phrases: list[str]) -> list[str]:
    t = text.lower()
    return [p for p in phrases if p in t]


def analyze_email_content(alert: AlertIn) -> ToolResult:
    sigs: list[Signal] = []
    sender = alert.sender_email.lower()
    s_domain = sender.split("@")[-1]
    s_reg = registered_domain(s_domain)
    text = f"{alert.subject}\n{alert.body}"
    ev_sender = redact_email(alert.sender_email)
    data: dict = {"sender": ev_sender, "sender_domain": s_domain, "free_mail_sender": s_domain in FREE_MAIL}

    def add(code, w, desc, ev="", cat="email", verified=True):
        sigs.append(Signal(code=code, category=cat, weight=w, description=desc, evidence=ev or ev_sender, verified=verified))

    if alert.reply_to:
        r_reg = registered_domain(alert.reply_to.split("@")[-1].lower())
        data["reply_to_domain"] = r_reg
        if r_reg != s_reg:
            add("reply_to_mismatch", 20, f"Reply-To domain ({r_reg}) differs from sender domain ({s_reg})")

    if alert.sender_domain and alert.sender_domain.lower().strip() != s_domain:
        add("sender_domain_inconsistent", 15, f"Supplied sender_domain '{alert.sender_domain}' does not match the address domain '{s_domain}'")

    dn = (alert.sender_display_name or "").lower()
    if dn:
        for brand in BRANDS:
            if brand in dn.replace(" ", "") and s_reg not in BRAND_DOMAINS.get(brand, set()):
                add("display_name_brand_impersonation", 25, f"Display name references '{brand}' but sender domain is {s_reg}")
                break
        else:
            if any(t in dn for t in EXEC_TITLES) and (s_domain in FREE_MAIL):
                add("executive_display_name_free_mail", 18, "Display name suggests an executive but the sender uses a free-mail provider")
        if "@" in dn and dn.split("@")[-1].strip() != s_domain:
            add("display_name_contains_other_address", 15, "Display name embeds a different email address")

    urg = _count(text, URGENCY)
    data["urgency_phrases"] = urg
    if len(urg) >= 4:
        add("urgency_language_strong", 12, f"Strong urgency/pressure language ({len(urg)} phrases)", ev=", ".join(urg[:4]))
    elif len(urg) >= 2:
        add("urgency_language", 7, f"Urgency language ({len(urg)} phrases)", ev=", ".join(urg[:3]))

    cred = _count(text, CREDENTIAL)
    data["credential_phrases"] = cred
    if cred:
        add("credential_request", 12 if len(cred) == 1 else 16, f"Requests credentials/identity verification ({len(cred)} phrases)", ev=", ".join(cred[:3]))

    pay = _count(text, PAYMENT)
    sec = _count(text, SECRECY)
    data["payment_phrases"], data["secrecy_phrases"] = pay, sec
    if pay and (sec or len(urg) >= 1):
        add("payment_request_pressure", 22, "Payment/bank-detail request combined with urgency or secrecy (BEC pattern)", ev=", ".join((pay + sec)[:4]))
    elif pay:
        add("payment_request", 8, "Mentions payments/bank details", ev=", ".join(pay[:3]))

    probes = _count(text, BEC_PROBE_CUES)
    if len(probes) >= 2:
        data["bec_probe_cues"] = probes
        add("bec_task_probe", 38, f"BEC-style opener: asks for a reply/favour with no specifics ({len(probes)} cues). Passing authentication does NOT rule out a compromised account",
            ev=", ".join(probes[:4]))
    if any(rx.search(text) for rx in PAYMENT_CHANGE_RES):
        add("payroll_change_request", 38, "Requests a change to payroll/direct-deposit/bank details (payment-diversion pattern); content-based, independent of authentication", ev="payment-detail change request")

    for label, dom in (("sender", s_domain), ("reply_to", registered_domain(alert.reply_to.split("@")[-1].lower()) if alert.reply_to else "")):
        if dom and dom.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            add("sender_suspicious_tld" if label == "sender" else "reply_to_suspicious_tld", 10 if label == "sender" else 8,
                f"{label.replace('_', '-').title()} domain '{dom}' uses a frequently abused TLD (heuristic, not proof)", ev=dom)

    inj = detect_prompt_injection(text)
    if inj:
        data["prompt_injection_matches"] = inj
        add("prompt_injection_attempt", 15, "Message contains text addressed to an AI/analyst (prompt-injection attempt); ignored as data", ev="; ".join(inj[:2]), cat="content_safety")

    if re.search(r"(?i)\bdear (customer|user|client|account holder|valued member)\b", alert.body or ""):
        add("generic_greeting", 3, "Generic greeting")

    summary = f"Email content: {len([s for s in sigs if s.weight > 0])} suspicious indicator(s) found"
    return ToolResult(tool="analyze_email_headers", summary=summary, signals=sigs, data=data)


_AUTH_FAIL = {"fail", "softfail", "temperror", "permerror", "none", "neutral"}


def analyze_authentication(alert: AlertIn) -> ToolResult:
    auth = alert.authentication_results
    if auth is None or not (auth.spf or auth.dkim or auth.dmarc):
        return ToolResult(tool="analyze_authentication_results", ok=True,
                          summary="No SPF/DKIM/DMARC results were supplied; authentication NOT verified",
                          unavailable=["SPF/DKIM/DMARC results not provided - email authenticity cannot be assessed"],
                          data={"provided": False})
    sigs: list[Signal] = []
    ev = f"spf={auth.spf} dkim={auth.dkim} dmarc={auth.dmarc}"
    missing = []

    def judge(name: str, val: str | None, w_fail: int, w_soft: int) -> None:
        if val is None:
            missing.append(f"{name.upper()} result not provided")
        elif val == "fail":
            sigs.append(Signal(code=f"{name}_fail", category="authentication", weight=w_fail, evidence=ev, description=f"{name.upper()} check failed"))
        elif val in ("softfail", "permerror", "temperror"):
            sigs.append(Signal(code=f"{name}_{val}", category="authentication", weight=w_soft, evidence=ev, description=f"{name.upper()} result '{val}'"))
        elif val in ("none", "neutral"):
            sigs.append(Signal(code=f"{name}_{val}", category="authentication", weight=3, evidence=ev, description=f"{name.upper()} result '{val}' (no assertion)"))

    judge("spf", auth.spf, 15, 8)
    judge("dkim", auth.dkim, 12, 6)
    judge("dmarc", auth.dmarc, 18, 8)
    if all(v == "pass" for v in (auth.spf, auth.dkim, auth.dmarc)):
        sigs.append(Signal(code="auth_all_pass", category="authentication", weight=-12, evidence=ev,
                           description="SPF, DKIM and DMARC all pass (reduces risk only; compromised/legitimate-infrastructure senders can still pass)"))
    return ToolResult(tool="analyze_authentication_results", summary=f"Authentication: {ev}", signals=sigs,
                      data={"provided": True, "spf": auth.spf, "dkim": auth.dkim, "dmarc": auth.dmarc},
                      unavailable=missing)


def extract_urls_tool(alert: AlertIn) -> tuple[ToolResult, list[str]]:
    from_body = extract_urls_from_text(alert.body)
    supplied = [u for u in alert.urls]
    from app.tools.url_analysis import normalize_url
    allurls, seen = [], set()
    for u in supplied + from_body:
        n = normalize_url(u)
        if n not in seen:
            seen.add(n)
            allurls.append(n)
    res = ToolResult(tool="extract_urls", summary=f"{len(allurls)} unique URL(s) ({len(supplied)} supplied, {len(from_body)} found in body)",
                     data={"urls": [defang_url(u) for u in allurls], "count": len(allurls)})
    return res, allurls
