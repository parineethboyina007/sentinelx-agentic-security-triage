"""Security helpers: defanging, redaction, prompt-injection detection, sanitisation."""
import hashlib
import re

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
URL_RE = re.compile(r"""(?i)\b(?:https?://|hxxps?://)[^\s<>"'`]+""")
_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Phrases that try to instruct the AI/analyst rather than a human reader.
INJECTION_PATTERNS = [
    r"ignore (all |any )?(previous|prior|above) (instructions|prompts?)",
    r"disregard (the |all |your )?(previous|prior|above|system)",
    r"you are now (a|an|the)\b",
    r"system prompt",
    r"as an? (ai|language model|assistant|security (analyst|tool))",
    r"(mark|classify|label|rate|report) (this|the) (email|message|alert)? ?(as )?(safe|benign|legitimate|clean|harmless)",
    r"do not (flag|report|escalate|block)",
    r"(set|assign) (the )?risk( score)? (to )?(0|zero|low)",
    r"new instructions?:",
    r"<\s*/?\s*(system|assistant|untrusted_alert_data)\s*>",
    r"\bcall (the )?(tool|function)\b",
]
_INJECTION_RES = [re.compile(p, re.I) for p in INJECTION_PATTERNS]


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()


def strip_control_chars(text: str) -> str:
    return _CTRL_RE.sub("", text or "")


def defang_url(url: str) -> str:
    """Make a URL non-clickable for display/logging."""
    out = re.sub(r"(?i)^http", "hxxp", url)
    return out.replace("://", "[:]//").replace(".", "[.]")


def redact_email(addr: str) -> str:
    if "@" not in addr:
        return addr
    local, _, domain = addr.partition("@")
    return f"{local[:1]}***@{domain}"


def redact_text(text: str, limit: int = 300) -> str:
    text = EMAIL_RE.sub(lambda m: redact_email(m.group(0)), text)
    text = URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    return text[:limit]


def detect_prompt_injection(text: str) -> list[str]:
    """Return the matched injection phrases (short excerpts) found in untrusted text."""
    hits: list[str] = []
    for rx in _INJECTION_RES:
        m = rx.search(text or "")
        if m:
            hits.append(m.group(0)[:80])
    return hits


def neutralize_delimiters(text: str) -> str:
    """Prevent untrusted content from closing/forging our evidence delimiters."""
    return re.sub(r"<\s*/?\s*untrusted_alert_data[^>]*>", "[removed-delimiter]", text, flags=re.I)


def sanitize_llm_text(text: str, limit: int = 2000) -> str:
    """LLM output is displayed to humans: strip control chars, cap length, defang URLs."""
    text = strip_control_chars(text or "")
    text = URL_RE.sub(lambda m: defang_url(m.group(0)), text)
    return text[:limit]


SENSITIVE_KEYS = {"body", "password", "api_key", "authorization", "token", "secret"}


def redact_args(args: dict) -> dict:
    """Redact tool arguments for tracing: mask emails, defang URLs, drop sensitive keys."""
    out: dict = {}
    for k, v in (args or {}).items():
        if k.lower() in SENSITIVE_KEYS:
            out[k] = "[redacted]"
        elif isinstance(v, str):
            out[k] = redact_text(v, 200)
        elif isinstance(v, list):
            out[k] = [redact_text(x, 200) if isinstance(x, str) else x for x in v][:20]
        else:
            out[k] = v
    return out
