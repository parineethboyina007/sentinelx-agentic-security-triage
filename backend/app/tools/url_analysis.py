"""URL extraction and static structure analysis. URLs are NEVER fetched."""
from __future__ import annotations

import re
from urllib.parse import parse_qs, unquote, urlsplit

from app.ai.schemas import Signal, ToolResult
from app.tools.domain_analysis import SHORTENERS, SUSPICIOUS_TLDS, detect_lookalike, split_domain
from app.utils.security import URL_RE, defang_url

_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_CRED_WORDS = {"login", "signin", "verify", "secure", "account", "update", "password", "confirm", "banking", "webmail", "auth"}
_EXEC_EXT = (".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".msi", ".iso", ".lnk", ".hta", ".zip", ".rar")


def normalize_url(url: str) -> str:
    url = url.strip()
    url = re.sub(r"(?i)^hxxp", "http", url).replace("[.]", ".").replace("[:]", ":")
    if not re.match(r"(?i)^https?://", url):
        url = "http://" + url
    return url


def extract_urls_from_text(text: str) -> list[str]:
    found = [m.group(0).rstrip(".,;:)>]}'\"") for m in URL_RE.finditer(text or "")]
    # bare www. links
    found += ["http://" + m.group(0).rstrip(".,;:)") for m in re.finditer(r"(?i)(?<![/\w])www\.[a-z0-9\-]+\.[a-z]{2,}[^\s<>\"']*", text or "")]
    out, seen = [], set()
    for u in found:
        n = normalize_url(u)
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def host_of(url: str) -> str:
    try:
        return (urlsplit(normalize_url(url)).hostname or "").lower()
    except ValueError:
        return ""


def analyze_url(url: str) -> ToolResult:
    raw = url
    url = normalize_url(url)
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return ToolResult(tool="analyze_url_structure", ok=False, summary="Malformed URL", error="unparseable URL",
                          signals=[Signal(code="url_malformed", category="url", weight=8, description="URL could not be parsed", evidence=defang_url(raw))])
    sigs: list[Signal] = []
    ev = defang_url(url)
    data: dict = {"url": ev, "host": host, "scheme": parts.scheme, "path": parts.path[:200]}

    def add(code: str, w: int, desc: str) -> None:
        sigs.append(Signal(code=code, category="url", weight=w, description=desc, evidence=ev))

    if not host:
        add("url_malformed", 8, "URL has no host")
        return ToolResult(tool="analyze_url_structure", summary="URL without host", signals=sigs, data=data)

    if _IP_RE.match(host):
        add("url_ip_host", 25, f"URL uses a raw IP address ({host}) instead of a domain")
        data["ip"] = host
    else:
        sub, reg, tld = split_domain(host)
        data.update(subdomain=sub, registered_domain=reg, tld=tld)
        if tld in SUSPICIOUS_TLDS:
            add("url_suspicious_tld", 10, f"TLD '.{tld}' is frequently abused (heuristic, not proof)")
        if sub and len(sub.split(".")) >= 3:
            add("url_excessive_subdomains", 8, f"{len(sub.split('.'))} subdomain levels")
        if host.startswith("xn--") or ".xn--" in host:
            add("url_punycode", 20, "Punycode (IDN) host - possible homograph attack")
        if reg in SHORTENERS:
            add("url_shortener", 12, f"Link shortener ({reg}) hides the final destination; destination not resolved (URLs are never visited)")
        lk = detect_lookalike(host)
        for m in lk["matches"]:
            if m["type"] in ("brand_in_subdomain", "homoglyph", "typosquat", "brand_in_domain"):
                w = {"brand_in_subdomain": 22, "homoglyph": 35, "typosquat": 30, "brand_in_domain": 24}[m["type"]]
                add(f"url_lookalike_{m['type']}", w, f"Host imitates brand: {m['detail']}")
        data["lookalike_matches"] = lk["matches"]

    if parts.username or "@" in parts.netloc:
        add("url_userinfo_at", 20, "URL contains '@' userinfo - real host differs from displayed text")
    decoded = unquote(url)
    if url.count("%") >= 3 and decoded != url and re.search(r"%(2e|2f|40|3a|00)", url, re.I):
        add("url_encoding_obfuscation", 10, "URL uses percent-encoding for structural characters")
    if parts.scheme == "http" and any(w in parts.path.lower() + (parts.query or "").lower() for w in _CRED_WORDS):
        add("url_http_credential_path", 6, "Unencrypted HTTP with credential-related path")
    if len(url) > 150:
        add("url_long", 4, f"Unusually long URL ({len(url)} chars)")
    words = [w for w in _CRED_WORDS if w in (parts.path or "").lower()]
    if len(words) >= 2:
        add("url_credential_keywords", 6, f"Path contains credential keywords: {', '.join(sorted(words))}")
    q = parse_qs(parts.query)
    for k, vs in q.items():
        if k.lower() in {"url", "redirect", "redir", "next", "continue", "dest", "target", "r", "u"}:
            for v in vs:
                h = host_of(v) if re.match(r"(?i)^(https?:)?//", v) else ""
                if h and h != host:
                    add("url_open_redirect", 8, f"Query parameter '{k}' redirects to another host")
    if parts.path.lower().endswith(_EXEC_EXT):
        add("url_executable_download", 15, "URL path points to an executable/archive download")

    summary = f"{host}: {len(sigs)} structural indicator(s)" if sigs else f"{host}: no suspicious structure detected"
    return ToolResult(tool="analyze_url_structure", summary=summary, signals=sigs, data=data)
