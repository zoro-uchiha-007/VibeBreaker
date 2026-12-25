export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export interface CoverageMap {
  ran: string[];
  partial: string[];
  not_checked: string[];
  not_run: string[];
  error: string[];
}

export interface Finding {
  id: string;
  check_id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  tool_used: string;
  location: string;
  code_snippet: string | null;
  explanation: string;
  suggested_fix: string;
  ai_prompt: string;
  fingerprint: string;
  metadata: Record<string, unknown> | null;
  dismissed: boolean;
  dismissal_reason: string | null;
  dismissed_at: string | null;
}

export interface CategoryBreakdown {
  category: string;
  finding_count: number;
  raw_deduction: number;
  cap: number;
  applied_deduction: number;
  was_capped: boolean;
}

export interface ScoreBreakdown {
  base_score?: number;
  deduction_matrix?: Record<string, Record<string, number>>;
  category_caps?: Record<string, number>;
  categories?: CategoryBreakdown[];
  total_applied_deduction?: number;
  pre_ceiling_score?: number;
  has_critical_finding?: boolean;
  critical_score_cap?: number;
  critical_cap_applied?: boolean;
  final_score: number | null;
  score_label?: string;
  coverage?: CoverageMap;
  severity_counts?: Record<string, number>;
  disclaimer?: string;
}

export interface CheckSummary {
  check_id: string;
  check_name: string;
  status: "ran" | "partial" | "not_checked" | "not_run" | "error";
  tool_used: string;
  finding_count: number;
  note: string;
}

export interface ScanSummary {
  id: string;
  mode: "zip" | "github" | "live";
  target_label: string;
  status: "queued" | "running" | "completed" | "failed";
  files_scanned: number | null;
  score: number | null;
  adjusted_score: number | null;
  dismissed_count: number;
  score_label: string | null;
  coverage: CoverageMap | null;
  summary_counts: Record<string, number> | null;
  database_engine: string | null;
  error_message: string | null;
  created_at: string;
  completed_at: string | null;
}

export interface ScanDetail extends ScanSummary {
  score_breakdown: ScoreBreakdown | null;
  adjusted_score_breakdown: ScoreBreakdown | null;
  checks_ran: CheckSummary[] | null;
  checks_skipped: CheckSummary[] | null;
  findings: Finding[];
}

export interface HealthInfo {
  status: string;
  app: string;
  bind_host: string;
  database: {
    engine: string;
    note: string;
    postgresql_tested: boolean;
  };
  tools: Record<string, boolean>;
  single_user_localhost_only: boolean;
  scans_enabled?: boolean;
  invite_required?: boolean;
}

export interface DomainVerification {
  id: string;
  domain: string;
  method: "dns_txt" | "well_known";
  token: string;
  instruction: string;
  verified: boolean;
  verified_at: string | null;
  expires_at: string | null;
  created_at: string;
}

export interface VerifyCheckResult {
  verification: DomainVerification;
  message: string;
}

export interface ScanDiff {
  current_scan_id: string;
  previous_scan_id: string;
  current_target: string;
  previous_target: string;
  current_score: number | null;
  previous_score: number | null;
  score_delta: number | null;
  fixed_count: number;
  new_count: number;
  remaining_count: number;
  fixed: Finding[];
  new: Finding[];
  remaining: Finding[];
}
