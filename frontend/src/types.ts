export type Verdict = "malicious" | "suspicious" | "benign" | "insufficient_evidence";
export interface InvSummary {
  id: string; alert_name: string; sender_domain: string; subject: string; status: string; mode: string | null; model: string | null;
  verdict: Verdict | null; severity: string | null; risk_score: number | null; confidence: number | null; is_synthetic_demo: boolean;
  created_at: string; completed_at: string | null; duration_ms: number | null; cost_usd: number;
  requested_mode?: string | null; fallback_reason?: string | null;
}
export interface Indicator { code: string; description: string; weight: number; category: string; source: string; verified: boolean; evidence: string; source_label?: string }
export interface ToolSection { summary: string; ok: boolean; data: Record<string, any>; indicators: Indicator[]; unavailable: string[] }
export interface Report {
  verdict: Verdict; risk_score: number; severity: string; confidence: number; confidence_basis: string; mode: string; model: string | null;
  summary: string; summary_source: string; llm_assessment: null | { summary: string; key_findings: string[]; hypotheses: string[]; recommended_actions: string[]; missing_information: string[] };
  supporting_evidence: string[]; contradicting_evidence: string[]; missing_information: string[]; unavailable_checks: string[]; recommended_actions: string[];
  risk_breakdown: { code: string; base_weight: number; occurrences: number; effective_weight: number; category: string; source: string }[];
  evidence_coverage: Record<string, boolean | null>;
  sections: Record<"email_analysis" | "url_analysis" | "domain_intelligence" | "threat_indicators" | "attachments", ToolSection[]>;
  evidence_timeline: { step: number; agent: string; tool: string; summary: string; signals: string[]; at: string }[];
  termination_reason: string; status: string; notes: string[];
  does_not_prove?: string[]; scoring_notes?: string[]; unavailable_checks_labeled?: { label: string; detail: string }[];
  llm_used?: boolean; requested_mode?: string | null; fallback_reason?: string | null;
}
export interface InvDetail extends InvSummary {
  summary: string | null; report: Report | null; termination_reason: string | null; error: string | null; input_tokens: number; output_tokens: number;
  iterations: number; tool_calls: number; tool_failures: number; llm_calls: number; retries: number; alert: Record<string, any>; evidence: Indicator[];
}
export interface Trace {
  trace_id: string; step: number; agent: string; kind: "llm_call" | "tool_call" | "orchestrator_decision" | "guard"; tool_name: string | null;
  arguments: Record<string, any>; started_at: string; ended_at: string; duration_ms: number; success: boolean; output_summary: string;
  model: string | null; input_tokens: number; output_tokens: number; cost_usd: number; retry_count: number; error: string | null;
  initiated_by: "claude" | "deterministic_playbook" | "orchestrator" | "guardrail";
}
export interface TraceResponse { investigation_id: string; status: string; mode: string | null; traces: Trace[]; totals: Record<string, number> }
export interface Sample { id: string; title: string; description: string; alert: Record<string, any> }

export interface Status {
  claude: { configured: boolean; model: string | null; state: "not_configured" | "configured_unverified" | "connected" | "error"; label: string; problems: string[]; last_verified_at: string | null; last_error_type: string | null };
  integrations: { virustotal: { configured: boolean }; local_threat_intelligence: { live: boolean; provenance: string }; reputation_provider: { live: boolean; provenance: string }; live_external_integrations_configured: boolean };
  available_modes: string[]; default_mode: string; limits: { max_iterations: number; max_execution_seconds: number; max_token_budget: number };
  verify?: { attempted: boolean; ok?: boolean; error?: string; input_tokens?: number; output_tokens?: number };
}
