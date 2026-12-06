import pytest

from app.ai.schemas import AlertIn, AttachmentMeta, AuthResults
from app.tools import attachment_analysis, domain_analysis as da, email_analysis as ea, threat_intelligence as ti, url_analysis as ua
from tests.conftest import make_alert


def codes(res):
    return {s.code for s in res.signals}


# ---- email parsing
def test_reply_to_mismatch_and_display_name_impersonation():
    r = ea.analyze_email_content(make_alert(sender_email="x@evil-mail.top", sender_display_name="PayPal Security", reply_to="help@other.xyz"))
    assert {"reply_to_mismatch", "display_name_brand_impersonation"} <= codes(r)


def test_legit_brand_display_name_not_flagged():
    r = ea.analyze_email_content(make_alert(sender_email="service@paypal.com", sender_display_name="PayPal"))
    assert "display_name_brand_impersonation" not in codes(r)


def test_bec_pattern_and_executive_free_mail():
    r = ea.analyze_email_content(make_alert(sender_email="ceo.name@gmail.com", sender_display_name="Jane Roe (CEO)", subject="Urgent",
                                            body="I am in a meeting. Urgent wire transfer needed, keep this confidential."))
    assert "payment_request_pressure" in codes(r) and "executive_display_name_free_mail" in codes(r)


def test_sender_domain_inconsistency():
    r = ea.analyze_email_content(make_alert(sender_email="a@real.com", sender_domain="other.com"))
    assert "sender_domain_inconsistent" in codes(r)


def test_clean_email_has_no_positive_signals():
    r = ea.analyze_email_content(make_alert(body="See you at lunch tomorrow."))
    assert not [s for s in r.signals if s.weight > 0]


# ---- authentication
def test_auth_missing_is_not_claimed_verified():
    r = ea.analyze_authentication(make_alert())
    assert r.data["provided"] is False and r.unavailable and "NOT verified" in r.summary and not r.signals


def test_auth_fail_and_pass():
    bad = ea.analyze_authentication(make_alert(authentication_results=AuthResults(spf="fail", dkim="none", dmarc="fail")))
    assert {"spf_fail", "dmarc_fail"} <= codes(bad)
    good = ea.analyze_authentication(make_alert(authentication_results=AuthResults(spf="PASS", dkim="pass", dmarc="pass")))
    assert codes(good) == {"auth_all_pass"} and good.signals[0].weight < 0


def test_partial_auth_reports_missing_parts():
    r = ea.analyze_authentication(make_alert(authentication_results=AuthResults(spf="pass")))
    assert any("DKIM" in u for u in r.unavailable)


# ---- URL extraction & analysis
def test_extract_urls_handles_defanged_and_dedupes():
    res, urls = ea.extract_urls_tool(make_alert(body="go hxxps://evil[.]top/x and https://evil.top/x also www.foo.com/a.", urls=["https://evil.top/x"]))
    assert "https://evil.top/x" in urls and any(u.startswith("http://www.foo.com") for u in urls)
    assert len([u for u in urls if u == "https://evil.top/x"]) == 1
    assert all("[.]" in u for u in res.data["urls"])  # output is defanged


def test_ip_url_userinfo_encoding_executable():
    assert "url_ip_host" in codes(ua.analyze_url("http://203.0.113.9/login"))
    assert "url_userinfo_at" in codes(ua.analyze_url("http://paypal.com@evil.top/x"))
    assert "url_executable_download" in codes(ua.analyze_url("https://files.example.org/setup.exe"))
    assert "url_encoding_obfuscation" in codes(ua.analyze_url("https://a.example.org/%2e%2e%2f%40x%3a"))


def test_punycode_and_shortener_and_subdomain_brand():
    assert "url_punycode" in codes(ua.analyze_url("https://xn--pypal-4ve.com/login"))
    assert "url_shortener" in codes(ua.analyze_url("https://bit.ly/abc123"))
    assert "url_lookalike_brand_in_subdomain" in codes(ua.analyze_url("https://paypal.secure-check.top/login"))


def test_benign_url_clean():
    r = ua.analyze_url("https://github.com/org/repo")
    assert not r.signals


def test_malformed_url_does_not_crash():
    r = ua.analyze_url("http://[::1")
    assert r.ok is False and r.signals


# ---- domain analysis
def test_registered_domain_multi_suffix():
    assert da.split_domain("a.b.example.co.uk") == ("a.b", "example.co.uk", "uk")
    assert da.registered_domain("mail.google.com") == "google.com"


@pytest.mark.parametrize("domain,expected", [("paypa1.com", "homoglyph"), ("micr0soft.com", "homoglyph"), ("paypal-secure-login.top", "brand_in_domain"),
                                             ("docusgn.com", "typosquat"), ("rnicrosoft.com", "homoglyph")])
def test_lookalike_detected(domain, expected):
    assert expected in {m["type"] for m in da.detect_lookalike(domain)["matches"]}


@pytest.mark.parametrize("domain", ["paypal.com", "microsoft.com", "purchase.com", "acme-corp.com", "googleapis.example.org", "mail.google.com"])
def test_lookalike_no_false_positive(domain):
    assert not da.detect_lookalike(domain)["matches"], domain


def test_reputation_mock_is_labelled_and_virustotal_disabled(settings):
    r = da.lookup_reputation("paypa1-secure-login.top", settings)
    assert r.data["providers"]["mock_provider"]["provenance"] == "mock_provider_synthetic"
    assert "disabled" in r.data["providers"]["virustotal"]["status"]
    assert all(s.verified is False for s in r.signals if s.source == "mock_provider")


def test_virustotal_only_used_with_key(settings, monkeypatch):
    called = []
    monkeypatch.setattr(da, "_virustotal_domain", lambda d, s: called.append(d) or {"malicious": 5, "suspicious": 0, "harmless": 1, "provenance": "x"})
    da.lookup_reputation("example.org", settings)
    assert not called
    s2 = settings.model_copy(update={"virustotal_api_key": "k"})
    r = da.lookup_reputation("example.org", s2)
    assert called == ["example.org"] and "virustotal_flagged" in codes(r)


def test_virustotal_failure_degrades_gracefully(settings, monkeypatch):
    def boom(d, s):
        raise RuntimeError("net down")
    monkeypatch.setattr(da, "_virustotal_domain", boom)
    r = da.lookup_reputation("example.org", settings.model_copy(update={"virustotal_api_key": "k"}))
    assert r.ok and any("VirusTotal" in u for u in r.unavailable)


# ---- threat intelligence
def test_ti_match_labelled_synthetic(settings):
    r = ti.check_indicator("paypa1-secure-login.top", "auto", settings)
    assert r.data["matched"] and r.data["source"] == "local_synthetic"
    assert r.signals[0].source == "local_synthetic_intel" and "SYNTHETIC" in r.signals[0].description


def test_ti_ip_url_hash_and_miss(settings):
    assert ti.check_indicator("203.0.113.45", "auto", settings).data["matched"]
    assert ti.check_indicator("http://paypa1-secure-login.top/signin/verify", "auto", settings).data["matched"]
    assert ti.check_indicator("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90", "auto", settings).data["type"] == "hash"
    miss = ti.check_indicator("totally-unknown.example", "auto", settings)
    assert not miss.data["matched"] and "NOT evidence of safety" in miss.summary and not miss.signals


# ---- attachments
@pytest.mark.parametrize("name,expected", [("invoice.pdf.exe", "attachment_double_extension"), ("run.scr", "attachment_dangerous_extension"),
                                           ("p.docm", "attachment_macro_enabled"), ("x.html", "attachment_html")])
def test_attachment_indicators(name, expected):
    assert expected in {s.code for s in attachment_analysis.inspect_one(AttachmentMeta(filename=name))}


def test_attachment_password_protected_and_benign_pdf():
    assert "attachment_password_protected" in {s.code for s in attachment_analysis.inspect_one(AttachmentMeta(filename="a.zip", password_protected=True))}
    assert not [s for s in attachment_analysis.inspect_one(AttachmentMeta(filename="report.pdf", mime_type="application/pdf")) if s.weight > 0]


def test_attachment_never_opened_is_disclosed():
    r = attachment_analysis.inspect_attachments(make_alert(attachments=[AttachmentMeta(filename="a.pdf")]))
    assert any("metadata analysis only" in u for u in r.unavailable)
