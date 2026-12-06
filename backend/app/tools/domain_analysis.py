"""Domain parsing, lookalike detection and (mock / optional VirusTotal) reputation lookups."""
from __future__ import annotations

import json
import re
from functools import lru_cache

import httpx

from app.ai.schemas import Signal, ToolResult
from app.config import Settings, get_settings

BRANDS = [
    "microsoft", "office365", "paypal", "google", "amazon", "apple", "docusign", "dropbox",
    "linkedin", "netflix", "chase", "wellsfargo", "fedex", "dhl", "zoom", "slack", "github",
    "okta", "adobe", "proofpoint", "outlook", "onedrive", "sharepoint", "facebook", "instagram",
]
BRAND_DOMAINS = {
    "microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com", "sharepoint.com"},
    "office365": {"office.com", "microsoft.com"}, "outlook": {"outlook.com", "microsoft.com", "office.com"},
    "onedrive": {"microsoft.com", "live.com"}, "sharepoint": {"sharepoint.com", "microsoft.com"},
    "paypal": {"paypal.com"}, "google": {"google.com", "gmail.com", "googlemail.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazonaws.com"}, "apple": {"apple.com", "icloud.com"},
    "docusign": {"docusign.com", "docusign.net"}, "dropbox": {"dropbox.com"}, "linkedin": {"linkedin.com"},
    "netflix": {"netflix.com"}, "chase": {"chase.com"}, "wellsfargo": {"wellsfargo.com"},
    "fedex": {"fedex.com"}, "dhl": {"dhl.com"}, "zoom": {"zoom.us"}, "slack": {"slack.com"},
    "github": {"github.com"}, "okta": {"okta.com"}, "adobe": {"adobe.com"},
    "proofpoint": {"proofpoint.com"}, "facebook": {"facebook.com", "fb.com"}, "instagram": {"instagram.com"},
}
# Minimal multi-label public suffix list (no external PSL dependency; documented limitation).
MULTI_SUFFIXES = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.in", "co.jp", "com.br", "co.nz", "co.za", "com.mx", "com.cn"}
SUSPICIOUS_TLDS = {"top", "xyz", "click", "icu", "work", "zip", "mov", "country", "gq", "tk", "cf", "ml", "ga", "support", "rest", "monster", "buzz"}
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "aol.com", "proton.me", "protonmail.com", "icloud.com", "mail.com", "gmx.com"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy"}
_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s", "@": "a", "!": "i"})
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9\-_]{0,61}[a-z0-9_])?\.)+[a-z0-9\-]{2,63}$")


def normalize_domain(domain: str) -> str:
    return domain.strip().lower().rstrip(".")


def is_valid_domain(domain: str) -> bool:
    d = normalize_domain(domain)
    return bool(_DOMAIN_RE.match(d)) or bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", d))


def split_domain(host: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain, tld)."""
    host = normalize_domain(host)
    parts = host.split(".")
    if len(parts) < 2:
        return "", host, ""
    suffix2 = ".".join(parts[-2:])
    n = 3 if suffix2 in MULTI_SUFFIXES and len(parts) >= 3 else 2
    registered = ".".join(parts[-n:])
    sub = ".".join(parts[:-n])
    return sub, registered, parts[-1]


def registered_domain(host: str) -> str:
    return split_domain(host)[1]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _skeleton(label: str) -> str:
    s = label.translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w")
    return s


def detect_lookalike(domain: str) -> dict:
    """Pure analysis: does `domain` imitate a protected brand? Returns a dict of findings."""
    host = normalize_domain(domain)
    sub, reg, tld = split_domain(host)
    label = reg.split(".")[0]
    result: dict = {"domain": host, "registered_domain": reg, "matches": []}
    if host.startswith("xn--") or ".xn--" in host:
        result["matches"].append({"type": "punycode", "brand": None, "detail": "IDN/punycode label present"})
    for brand in BRANDS:
        legit = BRAND_DOMAINS.get(brand, set())
        if reg in legit:
            result["legitimate_brand_domain"] = brand
            continue
        skel = _skeleton(label)
        if label != brand and (skel == brand or _skeleton(brand) == skel):
            result["matches"].append({"type": "homoglyph", "brand": brand, "detail": f"'{label}' normalises to '{brand}'"})
        elif label != brand and len(brand) >= 5 and 0 < levenshtein(label, brand) <= 1 + (len(brand) >= 8):
            result["matches"].append({"type": "typosquat", "brand": brand, "detail": f"edit distance {levenshtein(label, brand)} from '{brand}'"})
        elif label != brand and (brand in label.split("-") or (len(brand) >= 6 and label.startswith(brand))):
            result["matches"].append({"type": "brand_in_domain", "brand": brand, "detail": f"brand '{brand}' embedded in '{label}'"})
        elif brand in _skeleton(label).replace("-", "") and brand not in label:
            result["matches"].append({"type": "homoglyph", "brand": brand, "detail": f"'{label}' contains obfuscated '{brand}'"})
        elif any(brand == p for p in sub.split(".")) and reg not in legit:
            result["matches"].append({"type": "brand_in_subdomain", "brand": brand, "detail": f"brand '{brand}' used as subdomain of '{reg}'"})
    # de-duplicate by (type, brand)
    seen, uniq = set(), []
    for m in result["matches"]:
        k = (m["type"], m["brand"])
        if k not in seen:
            seen.add(k)
            uniq.append(m)
    result["matches"] = uniq
    return result


_LOOKALIKE_WEIGHTS = {"homoglyph": 40, "typosquat": 32, "brand_in_domain": 28, "brand_in_subdomain": 22, "punycode": 20}


def lookalike_tool(domain: str) -> ToolResult:
    r = detect_lookalike(domain)
    signals = []
    for m in r["matches"]:
        signals.append(Signal(
            code=f"lookalike_{m['type']}", category="domain", weight=_LOOKALIKE_WEIGHTS[m["type"]],
            description=f"Lookalike domain ({m['type']}): {m['detail']}",
            evidence=r["domain"]))
    summary = (f"{r['domain']}: {len(signals)} lookalike indicator(s)" if signals
               else f"{r['domain']}: no lookalike pattern against {len(BRANDS)} protected brands")
    return ToolResult(tool="detect_lookalike_domain", summary=summary, signals=signals, data=r)


# ---------------------------------------------------------------- reputation

@lru_cache
def _mock_reputation_db(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)["domains"]


def lookup_reputation(domain: str, settings: Settings | None = None) -> ToolResult:
    """Mock reputation provider (always on) + optional VirusTotal (only with API key)."""
    settings = settings or get_settings()
    host = normalize_domain(domain)
    reg = registered_domain(host)
    signals: list[Signal] = []
    unavailable: list[str] = []
    data: dict = {"domain": host, "providers": {}}

    entry = _mock_reputation_db(str(settings.datasets_dir / "domain_reputation_mock.json")).get(reg)
    if entry:
        data["providers"]["mock_provider"] = {**entry, "provenance": "mock_provider_synthetic"}
        if entry["reputation"] == "bad":
            signals.append(Signal(code="mock_reputation_bad", category="reputation", weight=15, source="mock_provider",
                                  verified=False, evidence=reg,
                                  description=f"Mock reputation provider rates {reg} as bad (age {entry['age_days']}d). Synthetic data."))
        elif entry["reputation"] == "good":
            signals.append(Signal(code="mock_reputation_good", category="reputation", weight=-5, source="mock_provider",
                                  verified=False, evidence=reg,
                                  description=f"Mock reputation provider rates {reg} as good (age {entry['age_days']}d). Synthetic data."))
    else:
        data["providers"]["mock_provider"] = {"reputation": "unknown", "provenance": "mock_provider_synthetic"}

    if settings.virustotal_enabled:
        try:
            vt = _virustotal_domain(reg, settings)
            data["providers"]["virustotal"] = vt
            if vt["malicious"] + vt["suspicious"] > 0:
                signals.append(Signal(code="virustotal_flagged", category="reputation", weight=30 if vt["malicious"] >= 3 else 15,
                                      source="external_provider", evidence=reg,
                                      description=f"VirusTotal: {vt['malicious']} malicious / {vt['suspicious']} suspicious engine verdicts for {reg}"))
        except Exception as exc:  # network/provider failure must not kill the investigation
            unavailable.append(f"VirusTotal lookup failed for {reg}: {type(exc).__name__}")
            data["providers"]["virustotal"] = {"status": "unavailable"}
    else:
        data["providers"]["virustotal"] = {"status": "disabled (no API key configured)"}

    rep_known = entry is not None or "virustotal" in data["providers"] and "malicious" in data["providers"]["virustotal"]
    if not rep_known:
        unavailable.append(f"No reputation data available for {reg} (mock provider has no entry; no external provider)")
    return ToolResult(tool="lookup_domain_reputation", summary=f"{reg}: reputation {'resolved' if rep_known else 'unknown'}",
                      signals=signals, data=data, unavailable=unavailable)


def _virustotal_domain(domain: str, settings: Settings) -> dict:
    """Metadata lookup only - never visits the domain."""
    resp = httpx.get(f"https://www.virustotal.com/api/v3/domains/{domain}",
                     headers={"x-apikey": settings.virustotal_api_key or ""}, timeout=settings.tool_timeout_seconds)
    resp.raise_for_status()
    stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
    return {"malicious": int(stats.get("malicious", 0)), "suspicious": int(stats.get("suspicious", 0)),
            "harmless": int(stats.get("harmless", 0)), "provenance": "external_provider:virustotal"}
