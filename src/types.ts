export type ViewName =
  | "overview"
  | "logs"
  | "clients"
  | "filtering"
  | "dns"
  | "diagnostics"
  | "settings";

/** 兼容旧版视图名和托盘/外部跳转参数映射。 */
export type LegacyViewName =
  | "dashboard"
  | "traffic"
  | "security"
  | "filters"
  | "custom"
  | "about";

export type NavigableView = ViewName | LegacyViewName;

export type FilteringTab = "blocklists" | "rules" | "rewrites";
export type DiagnosticsTab = "trace" | "security";
export type SettingsTab = "general" | "about";

export type QueryLogFilter = "all" | "processed" | "blocked" | "failed";
export type QueryLogSourceFilter =
  | "all"
  | "upstream"
  | "cache"
  | "rewrite"
  | "blocked"
  | "refused"
  | "local_reverse";
export type QueryLogTypeFilter = "all" | "a" | "aaaa" | "https" | "other";
export type QueryLogSort = "newest" | "oldest" | "slowest";

export type QueryLogQuery = {
  filter: QueryLogFilter;
  search: string;
  domain: string | null;
  hours: number | null;
  source: QueryLogSourceFilter;
  queryType: QueryLogTypeFilter;
  sort: QueryLogSort;
};

export type MacosServiceState =
  | "not_registered"
  | "enabled"
  | "requires_approval"
  | "not_found"
  | "unknown";

export type MacosServiceStatus = {
  state: MacosServiceState;
  enabled: boolean;
  requiresApproval: boolean;
  expectedVersion: string;
  serviceVersion: string | null;
  needsRepair: boolean;
  /** launchd 已把服务判为 spawn failed：升级后启动约束失效，需注销重装 */
  blockedByLaunchd: boolean;
  /** 本次调用注销并重新注册了服务，macOS 26 会清掉批准状态，需重新授权 */
  approvalReset: boolean;
};

export type MacosSystemDnsServiceStatus = {
  serviceId: string;
  name: string;
  device: string | null;
  servers: string[] | null;
  backedUp: boolean;
  inEffect: boolean;
  usesLocalDns: boolean;
  conflict: boolean;
};

export type MacosSystemDnsBackupService = {
  serviceId: string;
  name: string;
  servers: string[] | null;
};

export type MacosSystemDnsStatus = {
  supported: boolean;
  managed: boolean;
  inEffect: boolean;
  conflict: boolean;
  recoveryPending: boolean;
  message: string;
  services: string[];
  activeServices: MacosSystemDnsServiceStatus[];
  backupServices: MacosSystemDnsBackupService[];
};

export type WindowsServiceState =
  | "not_installed"
  | "stopped"
  | "start_pending"
  | "stop_pending"
  | "running"
  | "continue_pending"
  | "pause_pending"
  | "paused";

export type WindowsServiceStatus = {
  state: WindowsServiceState;
  installed: boolean;
  running: boolean;
  ready: boolean;
  ipcReady: boolean;
  expectedVersion: string;
  serviceVersion: string | null;
  needsRepair: boolean;
  diagnostic: string | null;
};

export type WindowsSystemDnsStatus = {
  managed: boolean;
  inEffect: boolean;
  adapters: string[];
  activeAdapters: WindowsSystemDnsAdapterStatus[];
  backupAdapters: WindowsSystemDnsBackupAdapter[];
  restoreIpv4Automatic: boolean;
};

export type WindowsSystemDnsAdapterStatus = {
  name: string;
  ipv4Servers: string[] | null;
  ipv6Servers: string[] | null;
  backedUp: boolean;
  inEffect: boolean;
  usesLocalDns: boolean;
};

export type WindowsSystemDnsBackupAdapter = {
  name: string;
  ipv4Servers: string[] | null;
  ipv6Servers: string[] | null;
};

export type LinuxSystemDnsStatus = {
  supported: boolean;
  desired: boolean;
  effective: boolean;
  pending: boolean;
  conflict: boolean;
  message: string;
  resolvConfTarget: string | null;
  resolvedActive: boolean;
};

export type SystemDnsFallback = "automatic" | "dns114" | "google" | "custom";
export type WindowsSystemDnsFallback = SystemDnsFallback;

export type WindowsSystemDnsFallbackSelection = {
  preset: SystemDnsFallback;
  ipv4Servers?: string[];
  ipv6Servers?: string[];
};

export type NetworkInterfaceSummary = {
  name: string;
  ipv4: string[];
  ipv6: string[];
  is_loopback: boolean;
  is_active: boolean;
};

export type PlatformCapabilities = {
  background_service: boolean;
  system_dns: boolean;
  autostart: boolean;
  storage_migration: boolean;
  updater: boolean;
  web_auth: boolean;
};

export type PlatformInfo = {
  os: "windows" | "macos" | "linux" | "other";
  arch: string;
  app_version: string;
  runtime_kind: "desktop" | "web_admin";
  lan_ipv4: string[];
  lan_ipv6: string[];
  interfaces: NetworkInterfaceSummary[];
  capabilities: PlatformCapabilities;
};

export type ProtectionHealth = {
  observed_at: number;
  service_installed: boolean;
  service_running: boolean;
  service_ready: boolean;
  service_needs_repair: boolean;
  service_requires_approval: boolean;
  service_version: string | null;
  expected_version: string;
  dns_running: boolean;
  protection_paused: boolean;
  protection_paused_until: number | null;
  filters_enabled: boolean;
  active_block_rules: number;
  active_allow_rules: number;
  listen_addr: string;
  system_dns_supported: boolean;
  system_dns_managed: boolean;
  system_dns_in_effect: boolean;
  system_dns_conflict: boolean;
  system_dns_observed?: boolean;
  system_dns_pending?: boolean;
  last_error: string | null;
};

export type FilterSubscription = {
  id: string;
  name: string;
  url: string;
  enabled: boolean;
  rule_count: number;
  block_rule_count: number;
  allow_rule_count: number;
  ignored_rule_count: number;
  ignored_comment_count: number;
  ignored_regex_count: number;
  ignored_unsupported_count: number;
  ignored_invalid_count: number;
  last_updated: number | null;
  last_error: string | null;
};

export type UpstreamMode = "load_balance" | "parallel_requests" | "fastest_addr";

export type BlockingMode = "null_ip" | "nxdomain" | "refused" | "custom_ip";

export type FilterProxyMode = "system" | "direct" | "custom";

export type AppConfig = {
  schema_version: number;
  enabled: boolean;
  use_filters: boolean;
  listen_host: string;
  listen_port: number;
  listen_ipv6: boolean;
  listen_ipv6_host: string;
  upstream_dns: string;
  fallback_dns: string;
  bootstrap_dns: string;
  upstream_mode: UpstreamMode;
  dnssec_enabled: boolean;
  domain_upstream_rules: string;
  client_upstream_rules: string;
  client_filtering_rules: string;
  client_policy_groups: string;
  family_safe_search: boolean;
  family_blocked_services: string;
  allowed_clients: string;
  blocked_clients: string;
  rate_limit_per_second: number;
  refuse_any: boolean;
  filter_update_interval_hours: number;
  filter_max_size_mb: number;
  filter_proxy_mode: FilterProxyMode;
  filter_proxy_url: string;
  filter_system_proxy_url: string;
  allow_insecure_http: boolean;
  query_log_enabled: boolean;
  anonymize_client_ip: boolean;
  launch_at_startup: boolean;
  query_log_retention_hours: number;
  statistics_enabled: boolean;
  statistics_retention_hours: number;
  security_event_retention_hours: number;
  dns_cache_enabled: boolean;
  dns_cache_size: number;
  dns_cache_min_ttl: number;
  dns_cache_max_ttl: number;
  dns_cache_optimistic: boolean;
  dns_cache_optimistic_max_stale_seconds: number;
  dns_cache_prefetch_enabled: boolean;
  dns_cache_prefetch_hit_threshold: number;
  runtime_watchdog_enabled: boolean;
  runtime_watchdog_interval_seconds: number;
  web_admin_session_idle_minutes: number;
  web_admin_secure_cookie: boolean;
  monitoring_api_enabled: boolean;
  monitoring_api_listen_host: string;
  monitoring_api_port: number;
  monitoring_api_token: string;
  blocking_mode: BlockingMode;
  blocking_response_ttl: number;
  blocking_custom_ipv4: string;
  blocking_custom_ipv6: string;
  rebinding_protection_enabled: boolean;
  rebinding_allowed_domains: string;
  cname_cloaking_enabled: boolean;
  private_reverse_dns_enabled: boolean;
  dns_rewrites: string;
  system_hosts_enabled: boolean;
  client_names: string;
  query_log_ignored_domains: string;
  statistics_ignored_domains: string;
  filters: FilterSubscription[];
  blacklist: string;
};

export type RuleSummary = {
  block_rules: number;
  allow_rules: number;
  ignored_rules: number;
  ignored_comment_rules: number;
  ignored_regex_rules: number;
  ignored_unsupported_rules: number;
  ignored_invalid_rules: number;
};

export type TrafficBucket = {
  minute: number;
  queries: number;
  blocked: number;
  bytes?: number;
};

export type TrafficTotals = {
  client_bytes_in: number;
  client_bytes_out: number;
  upstream_bytes_out: number;
  upstream_bytes_in: number;
  cache_saved_bytes: number;
};

export type UpstreamRequestStat = {
  upstream: string;
  requests: number;
};

export type UpstreamLatencyStat = {
  upstream: string;
  avg_ms: number;
};

export type DnsStats = {
  started_at: number | null;
  dashboard_started_at?: number | null;
  dashboard_ended_at?: number | null;
  queries: number;
  blocked: number;
  forwarded: number;
  failed: number;
  access_denied_total: number;
  rate_limited_total: number;
  refused_any_total: number;
  rebinding_blocked_total?: number;
  cname_cloaking_blocked_total?: number;
  dropped_udp_total: number;
  invalid_query_total?: number;
  worker_queue_dropped_total?: number;
  persistence_queue_dropped_total?: number;
  upstream_task_queue_rejected_total?: number;
  tcp_connection_rejected_total?: number;
  cache_hits?: number;
  cache_misses?: number;
  runtime_cache_hits?: number;
  runtime_cache_misses?: number;
  cache_stale_hits?: number;
  cache_refresh_started?: number;
  cache_refresh_completed?: number;
  cache_refresh_failed?: number;
  cache_prefetch_started?: number;
  cache_prefetch_completed?: number;
  cache_prefetch_failed?: number;
  cache_insertions?: number;
  cache_evictions?: number;
  cache_entries?: number;
  cache_bytes?: number;
  security_events: SecurityEvent[];
  last_query: string | null;
  last_blocked: string | null;
  last_error: string | null;
  query_domains?: Record<string, number>;
  blocked_domains?: Record<string, number>;
  client_requests?: Record<string, number>;
  client_blocked?: Record<string, number>;
  blocklist_hits?: Record<string, number>;
  traffic?: TrafficBucket[];
  traffic_totals?: TrafficTotals;
  domain_traffic?: Record<string, number>;
  client_traffic?: Record<string, number>;
  upstream_requests?: UpstreamRequestStat[];
  upstream_avg_latency?: UpstreamLatencyStat[];
};

export type SecurityEvent = {
  event_type:
    | "access_denied"
    | "rate_limited"
    | "invalid_query"
    | "web_auth_login"
    | "web_auth_failed"
    | "web_auth_locked"
    | "web_auth_password_changed";
  protocol: "udp" | "tcp";
  client_ip: string;
  reason: string;
  first_seen_at: number;
  last_seen_at: number;
  count: number;
};

export type RuntimeStatus = {
  running: boolean;
  protection_paused: boolean;
  protection_paused_until: number | null;
  listen_addr: string;
  upstream_dns: string;
  summary: RuleSummary;
  stats: DnsStats;
  error: string | null;
  log_stats_window_hours?: number | null;
  stats_source?: "persisted" | "runtime" | null;
  log_stats_error?: string | null;
};

export type QueryLogResponseAnswer = {
  record_type: number;
  value: string;
  ttl: number;
};

export type QueryLogResponseSummary = {
  code: number;
  answer_count: number;
  answers: QueryLogResponseAnswer[];
  truncated: boolean;
};

export type QueryLogRecord = {
  id: number;
  timestamp: number;
  domain: string;
  query_type: number | null;
  query_class: number | null;
  transport: "udp" | "tcp" | null;
  response_source:
    | "upstream"
    | "cache"
    | "rewrite"
    | "blocked"
    | "refused"
    | "local_reverse"
    | null;
  response: QueryLogResponseSummary | null;
  client_ip: string | null;
  blocked: boolean;
  forwarded: boolean;
  failed: boolean;
  upstream_server: string | null;
  upstream_duration_ms: number | null;
  processing_duration_ms: number | null;
  error: string | null;
  matched_rule: string | null;
  rule_source: string | null;
  rule_type: string | null;
  important_overrode: boolean;
  allowlist_rule: string | null;
};

export type QueryLogPage = {
  records: QueryLogRecord[];
  total: number;
  page: number;
  page_size: number;
  next_cursor: string | null;
};

export type FilterUpdateResult = {
  task_id?: string | null;
  // 只有明确的 true 可作为本次配置已提交的凭据。
  config_committed?: boolean;
  status: RuntimeStatus;
  updated: number;
  failed: number;
  cancelled: number;
  message: string;
};

export type QueryLogRuleAction = "block" | "allow" | "rewrite";

export type QueryLogRuleActionResult = {
  status: RuntimeStatus;
  config: AppConfig;
  changed: boolean;
  message: string;
};

export type UpstreamDiagnosticResult = {
  upstream: string;
  success: boolean;
  latency_ms: number | null;
  response_code: number | null;
  authenticated_data: boolean;
  answers: QueryLogResponseAnswer[];
  error: string | null;
};

export type DnsDiagnosticReport = {
  domain: string;
  query_type: string;
  client_ip: string | null;
  client_policy: "filter" | "bypass";
  client_policy_source: string | null;
  local_status: "allowed" | "blocked" | "bypassed" | "rewrite" | "paused" | "stopped";
  local_detail: string;
  matched_rule: string | null;
  rule_source: string | null;
  rule_type: string | null;
  allowlist_rule: string | null;
  important_overrode: boolean;
  upstreams: UpstreamDiagnosticResult[];
};

export type DiagnosticStepStatus = "pass" | "match" | "skip" | "block" | "warn" | "error";

export type DiagnosticStep = {
  stage: string;
  title: string;
  status: DiagnosticStepStatus;
  detail: string;
  duration_ms: number | null;
};

export type EnhancedDnsDiagnosticReport = {
  domain: string;
  normalized_domain: string;
  query_type: string;
  mode: "preview" | "resolve";
  client_ip: string | null;
  client_policy: "filter" | "bypass";
  client_policy_source: string | null;
  final_status:
    | "allowed"
    | "blocked"
    | "bypassed"
    | "rewrite"
    | "paused"
    | "stopped"
    | "cached"
    | "refused"
    | "failed";
  final_detail: string;
  matched_rule: string | null;
  rule_source: string | null;
  rule_type: string | null;
  allowlist_rule: string | null;
  important_overrode: boolean;
  route_source: "global" | "domain_rule" | "client_rule" | "local";
  route_rule: string | null;
  selected_upstreams: string[];
  cache_status: "hit" | "stale" | "miss" | "bypassed" | "disabled";
  cache_ttl_remaining: number | null;
  steps: DiagnosticStep[];
  answers: QueryLogResponseAnswer[];
  response_code: number | null;
  authenticated_data: boolean;
  upstreams: UpstreamDiagnosticResult[];
};

export type ClientInsightItem = {
  client_ip: string;
  display_name: string;
  name_source: "manual" | "ptr" | "anonymized" | "ip";
  queries: number;
  blocked: number;
  client_bytes: string;
  upstream_bytes: string;
  cache_saved_bytes: string;
  policy_profile: string;
  policy_source: string | null;
  policy_scheduled: boolean;
  access_status: "allowed" | "denied" | "default";
};

export type ClientInsightsResponse = {
  window_hours: number;
  total_clients: number;
  anonymized: boolean;
  clients: ClientInsightItem[];
};

export type FilterPresetItem = {
  id: string;
  name: string;
  category: "ads" | "security" | "privacy" | "regional" | "family";
  url: string;
  homepage: string;
  description: string;
  recommended: boolean;
};

export type UpstreamPresetItem = {
  id: string;
  name: string;
  protocol: "doh" | "dot" | "doq" | "udp";
  address: string;
  bootstrap: string[];
  region: "cn" | "global";
  privacy_note: string;
};

export type PresetCatalog = {
  filters: FilterPresetItem[];
  upstreams: UpstreamPresetItem[];
};

export type RuleLineDiagnostic = {
  line: number;
  severity: "warning" | "error";
  reason: "regex" | "unsupported" | "invalid";
  message: string;
};

export type RuleAnalysis = {
  summary: RuleSummary;
  disabled_rules: number;
  diagnostics: RuleLineDiagnostic[];
};

export type FilterUpdateTask = {
  task_id: string;
  phase: "queued" | "running" | "finished";
  cancel_requested: boolean;
  config_committed: boolean;
  succeeded: boolean;
};

export type FilterUpdateProgress = {
  recent_tasks?: FilterUpdateTask[];
  closed_task_id?: string | null;
  running: boolean;
  total: number;
  completed: number;
  updated: number;
  failed: number;
  cancel_requested: boolean;
  task_id?: string | null;
  config_committed?: boolean;
  last_finished_task_id?: string | null;
  last_finished_config_committed?: boolean;
  last_finished_succeeded?: boolean;
};

export type FilterCacheClearResult = {
  status: RuntimeStatus;
  removed_files: number;
  removed_bytes: number;
  message: string;
};

export type StorageInfo = {
  current_path: string;
  default_path: string;
  pending_path: string | null;
  migration_error: string | null;
  is_default: boolean;
  database_bytes: number;
  filter_cache_bytes: number;
  total_bytes: number;
};

export type StorageTargetAction = "current" | "migrate" | "use_existing";

export type StorageTargetInfo = {
  path: string;
  action: StorageTargetAction;
  database_bytes: number;
  filter_cache_bytes: number;
  total_bytes: number;
};

export type HistoryPoint = {
  index: number;
  value: number;
  label: string;
};

export type ChartPoint = HistoryPoint & {
  x: number;
  y: number;
};

export type WebAuthState = {
  passwordConfigured: boolean;
  authenticated: boolean;
};

export type ToastMessage = {
  id: string;
  text: string;
  tone: "info" | "success" | "warning" | "error";
};

export type ConfirmDialogRequest = {
  title: string;
  message: string;
  confirmLabel: string;
  cancelLabel?: string;
  danger?: boolean;
};
