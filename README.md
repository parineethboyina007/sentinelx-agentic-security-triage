# SentinelX — Agentic Security Alert Triage & Investigation

SentinelX takes a suspicious-email alert, investigates it with specialist tools, and returns a structured, evidence-based report. It runs in clearly separated modes:

| Mode label | What runs | Claude used? |
|---|---|---|
| `deterministic_demo` / `deterministic_baseline` | A fixed rule-based tool sequence | **No** |
| `agentic_llm` | Claude picks tools via Anthropic native tool use in a bounded loop | **Yes** |
| `deterministic_fallback` | Claude was requested but unavailable; deterministic playbook ran | **No** |

In every mode, **risk score, severity, verdict and confidence are computed by deterministic rules**. Claude can choose which evidence to gather and write a narrative (shown separately and labelled); it cannot change the verdict.

It is defensive and recommendation-only: it never visits URLs, opens attachments, scans targets, sends mail, or quarantines/blocks anything.

> **Status:** engineering/research project, tested on synthetic data only. Not production-ready. The Claude-assisted path has been verified with scripted fake responses and a mocked client — **it has not been run against the live Anthropic API by the author** (no key was available). See *Verification status*.

## Architecture

```mermaid
flowchart LR
  UI[React dashboard] -->|/api| API[FastAPI]
  API --> RES{resolve mode}
  RES -->|auto + key| ORCH
  RES -->|deterministic / no key / unavailable| PLAY[Deterministic playbook]
  subgraph ORCH[Orchestrator agent - bounded loop]
    direction TB
    LLM[(Claude native tool use)] <--> LOOP[validate - dedupe - execute - feed back]
    GUARD[iteration / time / token limits,<br/>duplicate + malformed-call guards,<br/>coverage gate, injection pre-scan]
  end
  LOOP --> REG[Tool registry - strict pydantic schemas, alert-bound arguments]
  PLAY --> REG
  REG --> AG[Email · URL/Domain · Threat-intel · Risk specialist agents]
  AG --> SIG[Evidence signals]
  SIG --> SCORE[Deterministic scoring engine = source of truth]
  ORCH -. mid-run failure .-> PLAY
  SCORE --> DB[(SQLite: investigations, evidence, traces, eval runs)]
```

**Specialist agents** (`EmailAnalysisAgent`, `UrlDomainIntelligenceAgent`, `ThreatIntelligenceAgent`, `RiskAssessmentAgent`) own their tools. They are deterministic capability providers, not LLM agents; only the orchestrator talks to Claude.

**Tools exposed to Claude:** `analyze_email_headers`, `analyze_authentication_results`, `extract_urls`, `analyze_url_structure`, `detect_lookalike_domain`, `check_local_threat_intelligence`, `lookup_domain_reputation`, `inspect_attachment_metadata`, `calculate_risk_score`, `generate_investigation_report`. All schemas are strict (`additionalProperties: false`), validated with Pydantic, and **bound to the alert** (a tool cannot be pointed at a URL/domain/hash that is not in the alert).

### Guardrails (each recorded as a trace event with a stable code)
`max_iterations`, `max_execution_time`, `token_budget_exhausted`, `duplicate_call`, `malformed_tool_call`, `unbound_argument`, `coverage_gate`, `too_many_tool_calls`, `invalid_llm_response`, `prompt_injection_detected`, `fallback_to_deterministic`, `integration_status`. Duplicate calls are always blocked and recorded (there is no "justified repeat" path; `calculate_risk_score` may be re-run only after new evidence exists).

### Trace provenance
Every event carries `initiated_by`: `claude` (Claude chose it), `deterministic_playbook`, `orchestrator`, or `guardrail`. The trace page shows this on each event and has filters for All / LLM calls / Tool calls / Orchestrator decisions / Guardrail events / Failures & retries. LLM request events store **metadata and hashes only** (message count, tools offered, prompt/evidence SHA-256, `content_stored: false`), never prompt text or email content.

## Setup

Requires Python 3.11+ and Node 18+.

```bash
# Backend (terminal 1)
cd backend
python3 -m venv .venv && source .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000

# Frontend (terminal 2)
cd frontend
npm install
npm run dev            # http://localhost:5173 (proxies /api to :8000)
```

Use `python -m …` so the venv's interpreter is used. An existing `backend/sentinelx.db` is upgraded automatically (additive column migration on startup).

### Run in deterministic mode (no API key)
Do nothing. Leave `ANTHROPIC_API_KEY` unset. The sidebar shows **"Claude unavailable — deterministic mode"**, investigations are labelled "Deterministic demo · no LLM", and everything (demo scenarios, dashboard, evaluation baseline) works.

### Enable Claude-assisted mode
1. `cp .env.example backend/.env` and set `ANTHROPIC_API_KEY=sk-ant-…` (`.env.example` contains placeholders only; `.env` is git-ignored). Set `ANTHROPIC_MODEL` to a model your account can use; the default is a convenience, not a guarantee.
2. Restart the backend. The sidebar shows **"Claude configured — not yet verified"**.
3. Open the status panel and press **Verify connection** (one tiny API call). On success it reads **"Claude connected"**. Authentication/model problems are reported without revealing the key.
4. On *New Investigation* choose **Auto** (Claude when available) or **Deterministic baseline**. If Claude is requested but unavailable, a visible notice explains the fallback.

Configurable (env): `SENTINELX_MAX_ITERATIONS`, `SENTINELX_MAX_EXECUTION_SECONDS`, `SENTINELX_MAX_TOKEN_BUDGET`, `SENTINELX_TOOL_TIMEOUT_SECONDS`, `SENTINELX_LLM_MAX_RETRIES`, `SENTINELX_PRICE_INPUT_PER_MTOK` / `…OUTPUT…` (cost *estimates* only; check current pricing). Invalid values fail fast at startup.

### Docker Compose (untested; no Docker in the authoring sandbox)
```bash
cp .env.example .env && docker compose up --build   # UI :8080, API :8000
```

### Tests
```bash
cd backend && source .venv/bin/activate && python -m pytest -q     # 143 tests
```

## API

`GET /api/status` (safe capability metadata) · `POST /api/status/verify` (one tiny real call, only if configured) · `POST /api/alerts/analyze?mode=auto|deterministic|claude` · `GET /api/alerts/samples` · `GET /api/investigations` · `GET /api/investigations/{id}` · `GET /api/investigations/{id}/traces` · `GET /api/dashboard/stats` · `GET /api/dashboard/metrics` · `POST /api/evaluate` (`configs`, `limit`, `dataset: primary|holdout`) · `GET /api/evaluate/latest?dataset=` · `GET /api/health`. Docs: `http://localhost:8000/docs`.

## Data provenance: synthetic vs mock vs external

| Source | Label in UI/reports | Reality |
|---|---|---|
| `datasets/threat_intelligence.json` | **local synthetic intelligence** | Invented indicators (IPs in RFC 5737 documentation ranges). Never real-world intel. A miss is not evidence of safety. |
| Reputation lookup | **mock provider (synthetic)** | Fabricated values, always marked unverified. |
| VirusTotal | **external provider** | Optional, **off** unless `VIRUSTOTAL_API_KEY` is set; metadata lookup only. Not exercised by the author against the live service. |
| Anything that failed or has no data | **unavailable/unverified** | Listed under missing information. |

Reports also include **"What this result does not prove"** (e.g. a synthetic-intel match is not real-world malice; an auth pass does not make mail legitimate; URLs were never visited; attachments never opened; the LLM narrative is not verified).

## Security model

- Alert content, URLs, attachment names and tool output are **untrusted evidence**: delimited, URLs defanged before reaching the model, forged delimiters neutralized; the system prompt states the trust boundary.
- A deterministic **pre-LLM injection scan** records injection attempts as evidence regardless of what Claude does.
- Claude cannot set scores (no-arg `calculate_risk_score`, extra fields rejected); tools are alert-bound; LLM text is sanitized and defanged.
- Raw email bodies are **not persisted** (SHA-256 + length only). Trace arguments are redacted. API keys are never logged, stored, traced, returned by any endpoint, or shown in errors (`repr=False`; provider exception text is never propagated).
- Request size limit 256 KB; strict validation; generic 500s.
- Recommendations are for humans; containment would need explicit human authorization.

## Evaluation

Run from the **AI Evaluation** page or `POST /api/evaluate`. The same labelled data goes through both configurations; metrics, confusion matrix and per-category results are shown separately per mode. Positive class = `malicious`/`suspicious`; `insufficient_evidence` is a negative prediction reported as an abstention. Because the verdict is deterministic, differences between deterministic and Claude-assisted runs should come from **tool selection / evidence coverage** (reported as "avg evidence coverage"), not from Claude altering verdicts. Claude-assisted evaluation is disabled without a key and costs real API money; use `limit` first.

### Diagnosis of the five original false negatives (primary dataset, 116 alerts)

| ID | Category | Cause | Fix (explainable rule) |
|---|---|---|---|
| EV-036, EV-051 | compromised-account BEC | No rule for BEC "availability-probe" openers; SPF/DKIM/DMARC pass subtracted 17 points, which says nothing about a compromised legitimate account | `bec_task_probe` (≥2 opener cues); benign offsets are not applied against content-based BEC signals (recorded as a scoring note) |
| EV-111 | compromised-account BEC | Payroll/direct-deposit change scored only 8 (`payment_request` required urgency/secrecy) | `payroll_change_request` regex rule |
| EV-047, EV-082 | malicious URL | Abused-TLD heuristic applied only to URL hosts, never the sender domain; shortener alone = 12 | `sender_suspicious_tld` / `reply_to_suspicious_tld` + explicit correlation rule `corr_opaque_link_abused_tld_sender` |

### Results (deterministic baseline, measured in the authoring sandbox)

| Dataset | n | TP/FP/TN/FN | Accuracy | Precision | Recall | F1 | FPR | FNR | Abstain |
|---|---|---|---|---|---|---|---|---|---|
| Primary, **before** fixes | 116 | 55/0/56/5 | 95.7% | 100% | 91.7% | 95.7% | 0% | 8.3% | 10 |
| Primary, **after** fixes | 116 | 60/0/56/0 | 100% | 100% | 100% | 100% | 0% | 0% | 8 |
| **Holdout** (30 alerts, different wording) | 30 | 7/3/13/7 | 66.7% | 70.0% | 50.0% | 58.3% | 18.8% | 50.0% | 8 |

**How to read this:**
- The 100% on the primary set is **not evidence of real-world accuracy.** I wrote the dataset *and* the rules, and the new rules are fitted to the exact phrasings of the five misses. It shows the diagnosed gaps were closed, nothing more.
- The holdout set was written afterwards, with different wording and deliberately rule-breaking cases. It is the more realistic picture: the BEC-probe and payroll rules **false-positive on benign look-alike wording** (HO-015, HO-016, HO-024), and **7 malicious cases are missed** (gift-card/vague BEC without the exact cues, a shortener from a normal-looking domain, a macro attachment from a clean sender, a QR-code lure, an HTML attachment scoring 30 just under threshold, and an injection plus gift-card message). The same author wrote both sets, so even this is not an independent benchmark. I did not tune against it.
- Latency (≈2 ms avg) is in-process and excludes HTTP/DB.
- **Claude-assisted results: none measured.** The UI shows "skipped" and no numbers.

## Verification status (what was actually run)

- 143 pytest tests pass (Anthropic mocked; scripted fake LLM covers the loop, guardrails, fallback, redaction, scoring authority, evaluation maths, migration, BEC/URL regressions).
- Backend and frontend were started; a deterministic phishing investigation ran end-to-end; both evaluations ran; dashboard counts were verified equal to stored investigations; a headless-Chromium walkthrough of all pages showed **no console errors** (only React Router future-flag warnings).
- **Not run:** any real Claude investigation, Claude evaluation, "Verify connection", or live VirusTotal call (no keys). To confirm real tool use: after enabling Claude, run an investigation and check the trace shows `LLM call` events with token counts and tool calls tagged **Claude chose**.
- Docker files were not built.

## Known limitations

Hand-set heuristic weights; the BEC/TLD rules trade false positives for recall (see holdout); no header/EML parsing (auth results are supplied fields); no URL detonation, attachment sandboxing, HTML-body or QR analysis; tiny synthetic intel; mock reputation; simplified public-suffix handling; SQLite and in-process background tasks (a restart loses running investigations); no authentication or multi-tenancy (do not expose publicly); the LLM narrative is sanitized but not fact-checked; cost figures are estimates from configured prices.

## Future work

Calibrated/learned scoring; EML parsing; sandbox integration; independent labelled data; human approval workflow for containment; auth and queue workers; frontend tests; per-tool cost attribution.
