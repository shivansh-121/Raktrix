export type MembershipRole =
  | "owner"
  | "admin"
  | "developer"
  | "security_analyst"
  | "viewer";

export type AssetType =
  | "repository"
  | "database"
  | "backend_service"
  | "api"
  | "ai_application";

export type AssetEnvironment = "production" | "staging" | "development";

export type AssetCriticality = "critical" | "high" | "medium" | "low";

export type AssetStatus = "active" | "inactive" | "pending_connection";

export type AuditStatus = "success" | "denied" | "failure";

export type NavRouteKey =
  | "overview"
  | "threat-center"
  | "github-security"
  | "database-security"
  | "api-security"
  | "ai-security"
  | "assets"
  | "vulnerabilities"
  | "reports"
  | "integrations"
  | "policies"
  | "team"
  | "audit-logs"
  | "audit-log-detail"
  | "settings";

export interface User {
  id: string;
  email: string;
  full_name: string | null;
  is_active: boolean;
  two_factor_enabled: boolean;
  last_login_at: string | null;
  created_at: string;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
}

export interface AuthResponse {
  access_token?: string;
  refresh_token?: string;
  token_type: string;
  expires_in?: number;
  challenge_id?: string;
  requires_2fa: boolean;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  description: string | null;
  plan_tier: string;
  is_active: boolean;
  created_at: string;
  role: MembershipRole;
}

export interface Member {
  id: string;
  user_id: string;
  email: string;
  full_name: string | null;
  role: MembershipRole;
  created_at: string;
}

export interface Asset {
  id: string;
  organization_id: string;
  name: string;
  asset_type: AssetType;
  environment: AssetEnvironment;
  criticality: AssetCriticality;
  status: AssetStatus;
  identifier: string;
  description: string | null;
  metadata_json: Record<string, unknown> | null;
  last_seen_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface AuditLog {
  id: string;
  organization_id: string | null;
  actor_email: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  status: AuditStatus;
  severity: "critical" | "high" | "medium" | "low";
  ip_address: string | null;
  details_json: Record<string, unknown> | null;
  created_at: string;
}

export interface PaginatedAuditLogs {
  items: AuditLog[];
  total: number;
  limit: number;
  offset: number;
}

export interface AssetTypeBreakdown {
  asset_type: AssetType;
  count: number;
  active_count: number;
}

export interface CriticalityBreakdown {
  criticality: AssetCriticality;
  count: number;
}

export interface ModuleStatusItem {
  key: string;
  name: string;
  phase: string;
  status: string;
  summary: string;
}

export interface OverviewResponse {
  organization_id: string;
  organization_name: string;
  security_posture_label: string;
  total_assets: number;
  active_assets: number;
  critical_vulnerabilities: number;
  high_vulnerabilities: number;
  open_incidents: number;
  resolved_incidents: number;
  last_scan_at: string | null;
  assets_by_type: AssetTypeBreakdown[];
  assets_by_criticality: CriticalityBreakdown[];
  threat_activity: Array<{
    date: string;
    security_events: number;
    audit_events: number;
  }>;
  recent_events: AuditLog[];
  modules: ModuleStatusItem[];
}

export interface HealthResponse {
  status: string;
  app: string;
  environment: string;
  database: string;
  redis: string;
}

export type VulnerabilitySeverity = "critical" | "high" | "medium" | "low";
export type VulnerabilityCategory =
  | "secret_exposure"
  | "sast"
  | "dependency_cve"
  | "iac_misconfiguration";
export type VulnerabilityStatus = "open" | "in_review" | "resolved" | "ignored";

export interface IntegrationItem {
  id: string;
  provider: string;
  name: string;
  account_login: string | null;
  external_installation_id: string | null;
  status: string;
  permissions_json: Record<string, unknown> | null;
  last_verified_at: string | null;
  created_at: string;
}

export interface GitHubStatusResponse {
  github_app_configured: boolean;
  webhook_secret_configured: boolean;
  integration: IntegrationItem | null;
  scanners: Record<string, { available: boolean; binary: string }>;
}

export interface RepositoryItem {
  id: string;
  asset_id: string | null;
  full_name: string;
  default_branch: string;
  local_path: string | null;
  is_private: boolean;
  scan_policy_json: Record<string, boolean>;
  last_scanned_at: string | null;
  last_scan_status: string | null;
  created_at: string;
}

export interface ScanRunItem {
  id: string;
  repository_id: string;
  repository_name: string;
  trigger_type: string;
  pr_number: number | null;
  commit_sha: string | null;
  branch: string | null;
  status: string;
  scanners_executed_json: Record<string, string>;
  findings_count: number;
  summary_json: Record<string, unknown> | null;
  pr_check_status: string | null;
  started_at: string;
  completed_at: string | null;
}

export interface WebhookDeliveryItem {
  id: string;
  delivery_id: string;
  event_type: string;
  repository_full_name: string | null;
  signature_valid: boolean;
  status: string;
  payload_summary_json: Record<string, unknown> | null;
  received_at: string;
}

export interface VulnerabilityItem {
  id: string;
  repository_id: string | null;
  asset_id: string | null;
  title: string;
  description: string;
  category: VulnerabilityCategory;
  severity: VulnerabilitySeverity;
  status: VulnerabilityStatus;
  scanner_source: string;
  rule_id: string | null;
  cve_id: string | null;
  file_path: string | null;
  line_number: number | null;
  code_snippet_redacted: string | null;
  remediation_guidance: string | null;
  first_detected_at: string;
  last_detected_at: string;
  resolved_at: string | null;
}

export interface VulnerabilityAnalysis {
  vulnerability_id: string;
  detection_classification: string;
  summary: string;
  potential_impact: string;
  secure_pattern_recommendation: string;
  requires_developer_approval: boolean;
  ai_provider_status: string;
}

export type DatabaseEngine = "postgresql" | "mysql" | "mongodb" | "redis";
export type EventSeverity = "critical" | "high" | "medium" | "low";
export type InvestigationStatus = "open" | "investigating" | "resolved" | "dismissed";

export interface DatabaseConnectionItem {
  id: string;
  asset_id: string | null;
  name: string;
  engine: DatabaseEngine;
  host: string;
  port: number;
  database_name: string;
  readonly_username: string;
  ssl_mode: string;
  credential_ref: string;
  monitoring_mode: string;
  status: string;
  health_summary_json: Record<string, unknown> | null;
  last_checked_at: string | null;
  created_at: string;
}

export interface SecurityEventItem {
  id: string;
  asset_id: string | null;
  source_domain: "database" | "api" | "ai" | "github";
  event_type: string;
  severity: EventSeverity;
  detection_source: string;
  title: string;
  description: string;
  actor: string | null;
  source_ip: string | null;
  raw_summary_redacted: Record<string, unknown> | null;
  investigation_status: InvestigationStatus;
  occurred_at: string;
}

export interface BackendServiceItem {
  id: string;
  asset_id: string | null;
  name: string;
  base_url: string;
  environment: string;
  framework: string;
  ingest_key_prefix: string;
  status: string;
  request_volume_total: number;
  auth_failures_total: number;
  security_posture_json: Record<string, unknown> | null;
  last_telemetry_at: string | null;
  created_at: string;
}

export interface BackendServiceCreatedItem extends BackendServiceItem {
  ingest_key: string;
}

export type IncidentSeverity = "critical" | "high" | "medium" | "low";
export type IncidentStatus = "active" | "investigating" | "resolved" | "dismissed";

export interface IncidentItem {
  id: string;
  title: string;
  category: string;
  severity: IncidentSeverity;
  status: IncidentStatus;
  detection_source: string;
  summary: string;
  affected_assets_json: string[];
  evidence_refs_json: Array<Record<string, unknown>>;
  ai_investigation_json: {
    threat_title: string;
    threat_category: string;
    severity: string;
    confidence: number;
    affected_asset: string;
    potential_impact: string;
    recommended_action: string;
    requires_human_approval: boolean;
    provider_used: string;
    classification_breakdown: {
      confirmed_scanner_findings: number;
      rule_based_detections: number;
      ai_hypothesis: string;
    };
  } | null;
  assigned_analyst_email: string | null;
  remediation_steps: string | null;
  investigation_notes: string | null;
  first_detected_at: string;
  last_observed_at: string;
  resolved_at: string | null;
}

export interface AIInspectResult {
  allowed: boolean;
  tool_decision: string;
  requires_human_approval: boolean;
  detections: Array<{
    category: string;
    rule: string;
    severity: string;
    detail: string;
  }>;
  redacted_output: string | null;
  policy_authority: string;
}

export interface AISecurityStatus {
  guardrails_active: boolean;
  provider: {
    provider: string;
    configured: boolean;
    reachable: boolean;
    model: string;
    available_models?: string[];
  };
}

export interface AgentItem {
  id: string;
  name: string;
  hostname: string;
  os_platform: string;
  agent_version: string;
  api_key_prefix: string;
  status: "active" | "offline" | "revoked";
  approved_config_json: Record<string, unknown>;
  config_signature: string;
  last_heartbeat_at: string | null;
  created_at: string;
}

export interface AgentEnrollmentCreated {
  id: string;
  label: string;
  token_prefix: string;
  enrollment_token: string;
  expires_at: string;
}

export type PolicyType =
  | "pr_secret_block"
  | "pr_require_checks"
  | "critical_vuln_alert"
  | "db_anomaly_alert"
  | "require_remediation_approval"
  | "restrict_findings_access"
  | "alert_threshold";

export type PolicyEnforcementMode = "block" | "alert" | "require_approval";

export interface SecurityPolicyItem {
  id: string;
  name: string;
  policy_type: PolicyType;
  enabled: boolean;
  enforcement_mode: PolicyEnforcementMode;
  config_json: Record<string, unknown>;
  integrity_verified: boolean;
  created_at: string;
}

export interface PolicyEvalResult {
  policy_id: string;
  name: string;
  policy_type: string;
  enforcement_mode: string;
  status: "compliant" | "violated" | "tampered";
  reason: string;
}

export interface PasswordEvaluation {
  score: number;
  max_score: number;
  label: "weak" | "fair" | "good" | "strong" | string;
  acceptable: boolean;
  is_common: boolean;
  checks: Record<string, boolean>;
  suggestions: string[];
}

export interface NotificationItem {
  id: string;
  severity: string;
  title: string;
  message: string;
  source_type: string;
  source_id: string | null;
  is_read: boolean;
  read_at: string | null;
  created_at: string;
}

export interface SecurityReportSummary {
  organization_id: string;
  organization_name: string;
  generated_at: string;
  total_assets: number;
  total_scan_runs: number;
  open_vulnerabilities_total: number;
  open_vulnerabilities_by_severity: Record<string, number>;
  active_incidents: number;
  resolved_incidents: number;
  security_events_total: number;
  audit_events_total: number;
  policy_evaluations: PolicyEvalResult[];
}
