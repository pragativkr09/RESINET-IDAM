export type SectionId =
  | "protection"
  | "monitoring"
  | "zero-trust"
  | "iam"
  | "about";

export interface UserProfile {
  user_id: number;
  username: string;
  email: string;
  full_name: string;
  role_name: string;
  department: string;
  clearance_level: string;
  trust_baseline: number;
  is_active: boolean;
  permissions: string[];
  last_login_at: string | null;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  session_id: string;
  user: UserProfile;
}

export interface HealthResponse {
  status: string;
  app_name: string;
  environment: string;
  database: {
    connected: boolean;
    engine: string;
    version?: string;
    database: string;
    host: string;
    port: number;
    error?: string;
  };
  loaded_models: Record<string, boolean>;
  datasets_available: Record<string, boolean>;
}

export interface FeatureContribution {
  feature: string;
  value: string | number | boolean | null;
  baseline_reference?: number | null;
  contribution_pct?: number;
  deviation_z?: number;
  metric_label?: string;
  interpretation: string;
}

export interface FeatureProfile {
  name: string;
  data_type: string;
  kind: "numeric" | "categorical";
  missing_count: number;
  distinct_count: number;
  min: number | null;
  max: number | null;
  mean: number | null;
  top_values: { value: string; count: number; pct: number }[];
}

export interface DatasetProfile {
  filename: string;
  detected_dataset_type: string;
  domain: string;
  file_size_bytes: number | null;
  total_rows_in_file: number;
  num_columns: number;
  records_analyzed: number;
  records_skipped: number;
  missing_values_total: number;
  duplicate_rows: number;
  processing_status: string;
  feature_profiles: FeatureProfile[];
}

export interface BatchExplanation {
  summary: string;
  model_used: string;
  detection_method: string;
  flagged_count: number;
  known_attack_count: number;
  unknown_anomaly_count: number;
  dual_track_agreement_count: number;
  dual_track_disagreement_count: number;
  top_recurring_features: { feature: string; flagged_records: number }[];
  limitation_note: string;
}

export interface FlowPredictionItem {
  flow_id: string;
  row_number?: number | null;
  domain: string;
  dataset_source: string;
  detection_category: "KNOWN_ATTACK" | "UNKNOWN_ANOMALY" | "BENIGN";
  predicted_class: string;
  ground_truth_label: string | null;
  confidence_score: number;
  anomaly_score: number;
  anomaly_threshold: number;
  is_potential_zero_day: boolean;
  threat_severity: string;
  model_used: string;
  notes: string | null;
  methods_agree?: boolean | null;
  supervised_prediction?: string | null;
  anomaly_detector_flagged?: boolean | null;
  explanation?: string | null;
  recommended_action?: string | null;
  top_contributing_features?: FeatureContribution[];
  record_features?: Record<string, string | number | boolean | null> | null;
  record_values?: (string | number | boolean | null)[] | null;
}

export interface DetectionBatchResponse {
  report_id?: string | null;
  domain: string;
  dataset_source: string;
  filename?: string | null;
  rows_in_file?: number | null;
  model_used?: string | null;
  detection_method?: string | null;
  processing_status?: string;
  total_flows: number;
  benign_count: number;
  known_attack_count: number;
  unknown_anomaly_count: number;
  potential_zero_day_count: number;
  severity_breakdown: Record<string, number>;
  class_breakdown: Record<string, number>;
  scientific_disclaimer: string;
  feature_names?: string[];
  skipped_reasons?: string[];
  dataset_profile?: DatasetProfile | null;
  batch_explanation?: BatchExplanation | null;
  recommended_actions?: string[];
  results: FlowPredictionItem[];
}

export interface AlertRecord {
  alert_id: number;
  timestamp: string;
  flow_id: string;
  domain: string;
  dataset_source: string;
  detection_engine: string;
  detection_category: string;
  predicted_class: string;
  confidence_score: number;
  anomaly_score: number;
  anomaly_threshold: number;
  is_potential_zero_day: boolean;
  threat_severity: string;
  dest_port: number;
}

export interface MonitoringRunResponse {
  run_id: number;
  created_at: string;
  run_mode: string;
  domain: string;
  dataset_name: string;
  batch_size: number;
  records_processed: number;
  known_attacks_count: number;
  unknown_anomalies_count: number;
  mean_anomaly_score: number;
  drift_psi: number;
  drift_status: string;
  summary_notes: string;
  feature_drift_top: { feature: string; psi: number }[];
  timeline_points: {
    window: string;
    mean_anomaly_score: number;
    anomaly_rate_pct: number;
    attack_rate_pct: number;
    threshold: number;
  }[];
}

export interface AdaptiveUpdateRecord {
  update_id: number;
  created_at: string;
  model_name: string;
  dataset_name: string;
  update_type: string;
  candidate_samples: number;
  accepted_samples: number;
  rejected_poison_samples: number;
  threshold_before: number;
  threshold_after: number;
  val_metric_before: number;
  val_metric_after: number;
  fpr_before: number;
  fpr_after: number;
  safeguard_status: string;
  rationale: string;
}

export interface ZeroTrustPolicy {
  policy_id: number;
  policy_name: string;
  resource_name: string;
  action_name: string;
  required_permission: string;
  min_trust_score: number;
  allowed_zones: string;
  require_mfa: boolean;
  is_enabled: boolean;
  description: string;
  created_at: string;
}

export interface RiskFactorBreakdown {
  factor: string;
  status: string;
  impact: string;
  detail: string;
}

export interface ZeroTrustSessionContext {
  user_id: number;
  username: string;
  full_name: string;
  role_name: string;
  department: string;
  user_domain: string;
  clearance_level: string;
  trust_baseline: number;
  failed_login_attempts: number;
  session_id: string;
  session_zone: string;
  device_posture_score: number;
  mfa_verified: boolean;
  device_verification_source: string;
  mfa_verification_source: string;
}

export interface AccessEvaluationResponse {
  decision_id: number;
  decision: "ALLOW" | "STEP_UP_REQUIRED" | "DENY";
  display_decision: string;
  computed_trust_score: number;
  required_trust_score: number;
  risk_score: number;
  risk_level: string;
  behavior_risk_penalty: number;
  policy_name: string;
  user_domain: string;
  resource_domain: string;
  resource_sensitivity: string;
  effective_zone: string;
  effective_posture: number;
  effective_mfa: boolean;
  access_purpose?: string | null;
  reason: string;
  checks: { check: string; passed: boolean; detail: string }[];
  risk_factors: RiskFactorBreakdown[];
  evaluated_at: string;
}

export interface AccessDecisionRecord {
  decision_id: number;
  user_id: number | null;
  username: string | null;
  user_full_name?: string | null;
  user_role?: string | null;
  user_department?: string | null;
  policy_id?: number | null;
  policy_name?: string | null;
  required_permission?: string | null;
  required_trust_score?: number | null;
  allowed_zones?: string | null;
  require_mfa?: boolean | null;
  session_mfa_verified?: boolean | null;
  resource_name: string;
  action_name: string;
  network_zone: string;
  device_posture_score: number;
  behavior_risk_penalty: number;
  computed_trust_score: number;
  risk_score: number;
  risk_level: string;
  decision: string;
  reason: string;
  ip_source: string;
  evaluated_at: string;
}

export interface ZeroTrustStats {
  total_requests: number;
  access_granted: number;
  access_denied: number;
  additional_verification_required: number;
  high_risk_requests: number;
  total_policies: number;
  active_policies: number;
  high_risk_trust_cutoff: number;
}

export interface ZeroTrustResourceOption {
  resource_name: string;
  action_name: string;
  label: string;
  domain: string;
  sensitivity: string;
  description: string;
  policy_configured: boolean;
  policy_enabled: boolean;
  required_permission?: string | null;
  min_trust_score?: number | null;
}

export interface UserSummary {
  user_id: number;
  username: string;
  email: string;
  full_name: string;
  role_id: number;
  role_name: string;
  department: string;
  clearance_level: string;
  trust_baseline: number;
  is_active: boolean;
  failed_login_attempts: number;
  last_login_at: string | null;
  created_at: string;
}

export interface RoleSummary {
  role_id: number;
  role_name: string;
  description: string;
  privilege_tier: number;
  permissions: string[];
}

export interface PermissionSummary {
  permission_id: number;
  permission_code: string;
  resource_scope: string;
  description: string;
}

export interface SessionInfo {
  session_id: string;
  user_id: number;
  username: string;
  role_name: string;
  ip_address: string;
  network_zone: string;
  device_posture_score: number;
  mfa_verified: boolean;
  is_active: boolean;
  issued_at: string;
  expires_at: string;
  last_verified_at: string;
  revoked_at: string | null;
}

export interface AuditLogEntry {
  log_id: number;
  timestamp: string;
  user_id: number | null;
  username: string;
  event_type: string;
  user_action: string;
  details: string | null;
  status: string;
  ip_source: string;
}

export interface AboutResponse {
  project_title: string;
  acronym_meaning: Record<string, string>;
  overview: string;
  problem_statement: string;
  objectives: string[];
  proposed_system: string;
  architecture_layers: { layer: string; responsibility: string }[];
  technology_stack: Record<string, string[]>;
  methodology: { step: string; detail: string }[];
  roles_of_pillars: Record<string, string>;
  dataset_scope_and_limitations: string[];
}
