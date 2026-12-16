export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type VulnerabilityStatus =
  | "open"
  | "in_progress"
  | "fixed_pending_verification"
  | "resolved"
  | "accepted_risk"
  | "false_positive";

export type ScoreCategory =
  | "source_code"
  | "auth_authz"
  | "api"
  | "database"
  | "dependency"
  | "secret"
  | "infrastructure"
  | "configuration";

export interface ProjectSummary {
  id: string;
  name: string;
  slug: string;
  description: string;
  project_type: string;
  source_type?: string;
  location?: string;
  branch?: string | null;
  commit_sha?: string | null;
  detected_technologies: string[];
  unsupported_technologies: Array<{ technology: string; reason: string; file?: string }>;
  latest_score: number | null;
  release_gate_status: string | null;
  open_findings: number;
  created_at: string;
}

export interface VulnerabilityItem {
  id: string;
  project_id: string;
  project_name?: string;
  scan_id: string;
  title: string;
  description: string;
  category: ScoreCategory;
  module: string;
  scanner_name: string;
  rule_id: string;
  severity: Severity;
  cvss_score: number | null;
  cwe_id: string | null;
  cve_id: string | null;
  owasp_category: string | null;
  status: VulnerabilityStatus;
  confidence: string;
  remediation_summary: string;
  business_impact: string;
  regression_state: string;
  assigned_to: string | null;
  due_date: string | null;
  first_seen_at: string;
  affected_files: Array<{
    id: string;
    file_path: string;
    start_line: number | null;
    snippet_redacted: string | null;
  }>;
  evidence: Array<{ id: string; evidence_type: string; redacted_content: string }>;
  patch: {
    id: string;
    file_path: string;
    original_code: string;
    proposed_code: string;
    unified_diff: string;
    status: string;
  } | null;
}

export interface ScannerEngineItem {
  name: string;
  display_name: string;
  category: string;
  repository_url: string;
  license_name: string;
  platforms: string[];
  enabled: number;
  install_instructions: string;
  status: "available" | "unavailable" | "error";
  installed_version: string | null;
  latest_known_version: string;
  binary_path: string | null;
  health_status: string;
}
