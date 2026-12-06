"""Lookup against the local SYNTHETIC threat-intelligence dataset."""
from __future__ import annotations

import json
import re
from functools import lru_cache

from app.ai.schemas import Signal, ToolResult
from app.config import Settings, get_settings
from app.tools.domain_analysis import normalize_domain, registered_domain
from app.utils.security import defang_url

_IP_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
_HASH_RE = re.compile(r"^[a-f0-9]{64}$")


@lru_cache
def _load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return json.load(f)["indicators"]


def infer_type(indicator: str) -> str:
    i = indicator.strip().lower()
    if _HASH_RE.match(i):
        return "hash"
    if _IP_RE.match(i):
        return "ip"
    if re.match(r"^https?://", i):
        return "url"
    return "domain"


def check_indicator(indicator: str, indicator_type: str = "auto", settings: Settings | None = None) -> ToolResult:
    settings = settings or get_settings()
    itype = infer_type(indicator) if indicator_type == "auto" else indicator_type
    ind = indicator.strip().lower()
    if itype == "domain":
        ind = normalize_domain(ind)
    db = _load(str(settings.datasets_dir / "threat_intelligence.json"))
    hits = []
    for e in db:
        if e["type"] != itype:
            continue
        key = e["indicator"].lower()
        if key == ind or (itype == "domain" and registered_domain(ind) == key) or (itype == "url" and ind.rstrip("/") == key.rstrip("/")):
            hits.append(e)
    shown = defang_url(indicator) if itype == "url" else indicator
    if not hits:
        return ToolResult(tool="check_local_threat_intelligence",
                          summary=f"{itype} '{shown}': no match in local synthetic intelligence (absence is NOT evidence of safety)",
                          data={"indicator": shown, "type": itype, "matched": False, "source": "local_synthetic"})
    sigs = [Signal(code=f"ti_hit_{itype}", category="threat_intel", weight=60, source="local_synthetic_intel", verified=True,
                   evidence=shown, description=f"Local SYNTHETIC intel match [{h['category']}]: {h['description']}") for h in hits[:1]]
    return ToolResult(tool="check_local_threat_intelligence", summary=f"{itype} '{shown}': MATCH in local synthetic intel ({hits[0]['category']})",
                      signals=sigs, data={"indicator": shown, "type": itype, "matched": True, "source": "local_synthetic",
                                          "categories": [h["category"] for h in hits]})
