// Shared API types. Discord snowflakes are strings on the wire (see guard-core idstring).

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type Id = string;

export interface User {
  id: Id;
  username: string;
  global_name: string | null;
  avatar: string | null;
}

export interface UserGuild {
  user_id: Id;
  guild_id: Id;
  name: string;
  icon: string | null;
  owner: boolean;
  permissions: number;
  bot_present: boolean;
  updated_at: string;
}

export interface Guild {
  id: Id;
  name: string;
  icon: string | null;
  owner_id: Id | null;
  member_count: number;
  bot_joined_at: string;
  updated_at: string;
}

export interface NotificationSettings {
  incidents: boolean;
  raids: boolean;
  nukes: boolean;
  verifications: boolean;
  automations: boolean;
  weekly_digest: boolean;
}

export interface GuildSettings {
  log_channel_id: Id | null;
  alert_channel_id: Id | null;
  timezone: string;
  locale: string;
  retention_days: number;
  accent_color: string;
  notifications: NotificationSettings;
}

export interface PlanLimits {
  max_automations: number;
  max_workflow_steps: number;
  max_retention_days: number;
  threat_intel_providers: boolean;
  ai_assistant: boolean;
  extended_analytics: boolean;
  max_incident_export_days: number;
}

export interface PlanInfo {
  id: string;
  label: string;
  limits: PlanLimits;
}

export interface Subscription {
  guild_id: Id;
  plan: string;
  status: string;
  current_period_end: string | null;
  updated_at: string;
}

export interface Page<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
}

export interface PolicySummary {
  key: string;
  label: string;
  enabled: boolean;
  updated_at?: string | null;
  updated_by?: Id | null;
}

export interface PolicyDetail extends PolicySummary {
  policy: Record<string, any>;
}

export interface PendingPolicy {
  key: string;
  label: string;
  enabled: boolean;
  policy: Record<string, any>;
}

export interface RoleItem {
  id: Id;
  name: string;
}

export interface GuildDetail {
  guild: Guild;
  access: UserGuild;
  settings: GuildSettings;
  subscription: Subscription;
  plan: PlanInfo;
  policies: PolicySummary[];
  counts: { trusted_admins: number; protected_resources: number; exemptions: number; automations: number };
}

export interface MeResponse {
  user: User;
  csrf_token: string;
  expires_at: string;
  oauth_enabled: boolean;
  dev_login_enabled: boolean;
  guilds: UserGuild[];
}

export interface Evidence {
  kind: string;
  summary: string;
  data?: unknown;
}

export interface EventRow {
  id: string;
  guild_id: Id;
  category: string;
  event_type: string;
  severity: Severity;
  user_id: Id | null;
  actor_id: Id | null;
  channel_id: Id | null;
  message: string;
  incident_id: string | null;
  payload: Record<string, unknown>;
  created_at: string;
}

export interface DetectionRow {
  id: string;
  guild_id: Id;
  incident_id: string | null;
  category: string;
  kind: string;
  title: string;
  reason: string;
  severity: Severity;
  confidence: number;
  risk_score: number;
  evidence: Evidence[];
  recommended: Array<{ type: string; [k: string]: unknown }>;
  execution_status: string;
  blocked: boolean;
  user_id: Id | null;
  channel_id: Id | null;
  created_at: string;
}

export interface IncidentRow {
  id: string;
  guild_id: Id;
  category: string;
  title: string;
  summary: string;
  severity: Severity;
  confidence: number;
  risk_score: number;
  status: string;
  assigned_to: Id | null;
  resolution_notes: string | null;
  detection_count: number;
  affected_users: number;
  started_at: string;
  updated_at: string;
  ended_at: string | null;
  metadata: Record<string, unknown>;
}

export interface IncidentActionRow {
  id: number;
  incident_id: string;
  actor_id: Id | null;
  kind: string;
  action: string;
  detail: string;
  created_at: string;
}

export interface IncidentDetail {
  incident: IncidentRow;
  detections: DetectionRow[];
  events: EventRow[];
  actions: IncidentActionRow[];
}

export interface CaseRow {
  id: string;
  guild_id: Id;
  case_number: number;
  target_id: Id;
  target_username: string | null;
  moderator_id: Id;
  action: string;
  reason: string;
  duration_seconds: number | null;
  evidence: unknown;
  previous_offenses: number;
  status: string;
  expires_at: string | null;
  created_at: string;
}

export interface CaseNote {
  id: number;
  case_id: string;
  author_id: Id;
  content: string;
  created_at: string;
}

export interface AppealRow {
  id: string;
  guild_id: Id;
  case_id: string | null;
  user_id: Id;
  username: string | null;
  reason: string;
  status: string;
  resolution: string | null;
  resolved_by: Id | null;
  created_at: string;
  resolved_at: string | null;
}

export interface VerificationRecord {
  id: string;
  guild_id: Id;
  user_id: Id;
  username: string | null;
  method: string;
  status: string;
  attempts: number;
  challenge_hash: string | null;
  created_at: string;
  completed_at: string | null;
  expires_at: string | null;
}

export interface VerificationStats {
  total: number;
  pending: number;
  verified: number;
  failed: number;
  expired: number;
  escalated: number;
  conversion_rate: number;
  avg_completion_seconds: number | null;
}

export interface VerificationOverview {
  policy: Record<string, any>;
  stats_30d: VerificationStats;
  records: Page<VerificationRecord>;
  plan: PlanInfo;
}

export interface IntelRow {
  id: number;
  indicator: string;
  kind: string;
  source: string;
  severity: string;
  description: string;
  expires_at: string | null;
  created_at: string;
}

export interface ProviderStatus {
  provider: string;
  configured: boolean;
  enabled_by_policy: boolean;
  cooling_down: boolean;
}

export interface ThreatOverview {
  summary: { total: number; sources: Array<{ source: string; count: number }> };
  indicators: IntelRow[];
  total: number;
  providers: ProviderStatus[];
  policy: Record<string, any>;
  plan: PlanInfo;
  guild_source: string;
}

export interface TrustedAdmin {
  guild_id: Id;
  user_id: Id;
  added_by: Id | null;
  note: string;
  created_at: string;
}

export interface ProtectedResource {
  guild_id: Id;
  kind: string;
  target_id: Id;
  label: string;
  created_at: string;
}

export interface ExemptionRow {
  guild_id: Id;
  kind: string;
  target_id: Id;
  systems: string[];
  created_at: string;
}

export interface AutomationRow {
  id: string;
  guild_id: Id;
  name: string;
  description: string;
  enabled: boolean;
  priority: number;
  cooldown_seconds: number;
  trigger: { type?: string } | string;
  definition: Workflow;
  created_by: Id | null;
  created_at: string;
  updated_at: string;
}

export interface AutomationExecution {
  id: string;
  automation_id: string;
  guild_id: Id;
  status: string;
  dry_run: boolean;
  trigger_event_id: string | null;
  result: Record<string, any>;
  error: string | null;
  duration_ms: number;
  created_at: string;
}

export type CompareOp = "eq" | "ne" | "lt" | "lte" | "gt" | "gte" | "contains" | "not_contains" | "in";

export type Condition =
  | { type: "all" | "any"; conditions: Condition[] }
  | { type: "not"; condition: Condition }
  | { type: "account_age_days"; op: CompareOp; value: number }
  | { type: "risk_score"; op: CompareOp; value: number }
  | { type: "has_role"; role_id: Id }
  | { type: "in_channel"; channel_id: Id }
  | { type: "severity_at_least"; severity: Severity }
  | { type: "previous_offenses"; op: CompareOp; value: number }
  | { type: "field"; path: string; op: CompareOp; value: unknown };

export type WorkflowAction =
  | { type: "delete_messages"; count?: number | null }
  | { type: "warn"; reason?: string }
  | { type: "timeout"; minutes: number }
  | { type: "quarantine"; reason?: string }
  | { type: "notify_admins"; message: string }
  | { type: "create_incident"; title: string }
  | { type: "activate_lockdown"; minutes: number }
  | { type: "require_verification" }
  | { type: "add_role"; role_id: Id }
  | { type: "log"; message: string };

export type WorkflowNode =
  | { type: "action"; action: WorkflowAction; delay_seconds: number }
  | { type: "branch"; condition: Condition; then: WorkflowNode[]; otherwise: WorkflowNode[] };

export interface Workflow {
  nodes: WorkflowNode[];
}

export interface PlannedStep {
  action: WorkflowAction;
  delay_seconds: number;
  branch_path: string;
}

export interface WorkflowTemplate {
  id: string;
  name: string;
  description: string;
  trigger: string;
  definition: Workflow;
}

export interface TestResult {
  trigger: string;
  matched: boolean;
  steps: PlannedStep[];
  dry_run: boolean;
  execution?: AutomationExecution;
}

export interface MemberSnapshot {
  guild_id: Id;
  user_id: Id;
  username: string;
  display_name: string | null;
  account_created_at: string | null;
  joined_at: string;
  risk_score: number;
  risk_band: string;
  last_seen_at: string;
}

export interface MemberLookup {
  user_id: Id;
  snapshot: MemberSnapshot | null;
  cases: Page<CaseRow>;
  detections: Page<DetectionRow>;
  events: Page<EventRow>;
  offenses_in_window: number;
  escalation_window_days: number;
  active_punishments: CaseRow[];
}

export interface AuditLogRow {
  id: number;
  guild_id: Id | null;
  actor_id: Id | null;
  action: string;
  target: string | null;
  ip: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ModActorStat {
  moderator_id: Id;
  action: string;
  count: number;
}

export interface NotificationRow {
  id: string;
  guild_id: Id | null;
  user_id: Id | null;
  kind: string;
  title: string;
  body: string;
  read_at: string | null;
  created_at: string;
}

export interface OverviewStats {
  guild_id: Id;
  member_count: number;
  recent_joins: number;
  threats_detected: number;
  threats_blocked: number;
  detections_24h: number;
  blocked_24h: number;
  active_incidents: number;
  critical_incidents: number;
  moderation_actions: number;
  raid_attempts: number;
  verification: VerificationStats;
  security_status: string;
  security_score: number;
  plan: string;
  recent_events: EventRow[];
  open_incidents: IncidentRow[];
  recent_detections: DetectionRow[];
}

export interface DailyPoint {
  date: string;
  detections: number;
  blocked: number;
  events: number;
  moderation: number;
  joins: number;
  verifications: number;
  incidents: number;
}

export interface Analytics {
  days: number;
  daily: DailyPoint[];
  by_category: Array<{ category: string; count: number; blocked: number }>;
  by_severity: Array<{ severity: string; count: number }>;
  top_kinds: Array<{ kind: string; category: string; count: number }>;
  moderation_by_action: Array<{ action: string; count: number }>;
  verification: VerificationStats;
  automation: {
    executions: number;
    succeeded: number;
    failed: number;
    dry_runs: number;
    automated_responses: number;
    avg_duration_ms: number | null;
  };
  incidents_total: number;
  incidents_false_positive: number;
  false_positive_rate: number;
  detection_effectiveness: number;
}

export interface BillingInfo {
  subscription: Subscription;
  plan: PlanInfo;
  billing_enabled: boolean;
  note: string;
  tiers: Array<{ id: string; label: string; limits: PlanLimits; highlights: string[] }>;
}

export interface StatusInfo {
  status: string;
  version: string;
  updated_at: string;
  services: Array<{ name: string; status: string; detail: string }>;
  bot: Record<string, unknown> | null;
}

export interface AiAnswer {
  mode: string;
  answer: string;
  model: string;
  generated_at: string;
  context_bytes: number;
  disclaimer: string;
}
