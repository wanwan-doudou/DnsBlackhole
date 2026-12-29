import type {
  AppConfig,
  ClientInsightsResponse,
  EnhancedDnsDiagnosticReport,
  LinuxSystemDnsStatus,
  MacosServiceStatus,
  MacosSystemDnsStatus,
  PlatformInfo,
  PresetCatalog,
  ProtectionHealth,
  QueryLogPage,
  QueryLogRecord,
  RuleAnalysis,
  RuntimeStatus,
  StorageInfo,
  WindowsServiceStatus,
  WindowsSystemDnsStatus,
} from "./types";

/**
 * 仅用于开发模式下 URL 携带 `?preview=windows|macos|web` 时的浏览器实机视觉与交互验收。
 * 生产构建下由 import.meta.env.DEV 守卫完全剔除，绝不进入生产包或干扰真实后端通信。
 */
type PreviewMode = "windows" | "macos" | "web";

function activePreviewMode(): PreviewMode | null {
  if (!import.meta.env.DEV || typeof window === "undefined") {
    return null;
  }
  const value = new URLSearchParams(window.location.search).get("preview");
  if (value === "windows" || value === "macos" || value === "web") {
    return value;
  }
  return null;
}

const nowSec = () => Math.floor(Date.now() / 1000);

function buildDefaultConfig(): AppConfig {
  return {
    schema_version: 19,
    enabled: true,
    use_filters: true,
    listen_host: "0.0.0.0",
    listen_port: 53,
    listen_ipv6: true,
    listen_ipv6_host: "::",
    upstream_dns: "https://dns.alidns.com/dns-query\nhttps://doh.pub/dns-query\ntls://dns.quad9.net:853",
    fallback_dns: "223.5.5.5\n114.114.114.114",
    bootstrap_dns: "223.5.5.5\n119.29.29.29",
    upstream_mode: "load_balance",
    dnssec_enabled: true,
    domain_upstream_rules: "*.home.arpa => 192.168.1.1\n*.corp.internal => 10.0.0.53",
    client_upstream_rules: "192.168.1.50 => https://dns.quad9.net/dns-query",
    client_filtering_rules: "192.168.1.50 => family @ mon-fri 20:00-07:00\n192.168.1.88 => bypass",
    client_policy_groups: "study => filter, safe_search, block:tiktok|youtube",
    family_safe_search: true,
    family_blocked_services: "tiktok, roblox",
    allowed_clients: "127.0.0.0/8\n10.0.0.0/8\n172.16.0.0/12\n192.168.0.0/16\n::1/128\nfc00::/7\nfe80::/10",
    blocked_clients: "",
    rate_limit_per_second: 2000,
    refuse_any: true,
    filter_update_interval_hours: 24,
    filter_max_size_mb: 32,
    filter_proxy_mode: "system",
    filter_proxy_url: "",
    filter_system_proxy_url: "http://127.0.0.1:7897",
    allow_insecure_http: false,
    query_log_enabled: true,
    anonymize_client_ip: false,
    launch_at_startup: true,
    query_log_retention_hours: 2160,
    statistics_enabled: true,
    statistics_retention_hours: 720,
    security_event_retention_hours: 720,
    dns_cache_enabled: true,
    dns_cache_size: 4 * 1024 * 1024,
    dns_cache_min_ttl: 60,
    dns_cache_max_ttl: 3600,
    dns_cache_optimistic: true,
    dns_cache_optimistic_max_stale_seconds: 86400,
    dns_cache_prefetch_enabled: true,
    dns_cache_prefetch_hit_threshold: 5,
    runtime_watchdog_enabled: true,
    runtime_watchdog_interval_seconds: 30,
    web_admin_session_idle_minutes: 60,
    web_admin_secure_cookie: false,
    monitoring_api_enabled: true,
    monitoring_api_listen_host: "127.0.0.1",
    monitoring_api_port: 9153,
    monitoring_api_token: "",
    blocking_mode: "null_ip",
    blocking_response_ttl: 60,
    blocking_custom_ipv4: "",
    blocking_custom_ipv6: "",
    rebinding_protection_enabled: true,
    rebinding_allowed_domains: "home.arpa\nnas.local",
    cname_cloaking_enabled: true,
    private_reverse_dns_enabled: true,
    dns_rewrites: "nas.home.arpa 192.168.1.10 # 家用 NAS\nrouter.home.arpa 192.168.1.1 # 主路由\n*.dev.local 127.0.0.1",
    system_hosts_enabled: false,
    client_names: "127.0.0.1 本机电脑\n192.168.1.23 客厅 Apple TV\n192.168.1.50 书房 iPad\n192.168.1.88 开发工作站",
    query_log_ignored_domains: "connectivitycheck.gstatic.com",
    statistics_ignored_domains: "",
    filters: [
      {
        id: "adguard-dns",
        name: "AdGuard DNS filter",
        url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
        enabled: true,
        rule_count: 68420,
        block_rule_count: 66910,
        allow_rule_count: 1510,
        ignored_rule_count: 120,
        ignored_comment_count: 112,
        ignored_regex_count: 5,
        ignored_unsupported_count: 3,
        ignored_invalid_count: 0,
        last_updated: nowSec() - 3600,
        last_error: null,
      },
      {
        id: "217heidai-adblockdns",
        name: "217heidai AdBlock DNS",
        url: "https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockdns.txt",
        enabled: true,
        rule_count: 124580,
        block_rule_count: 123990,
        allow_rule_count: 590,
        ignored_rule_count: 64,
        ignored_comment_count: 64,
        ignored_regex_count: 0,
        ignored_unsupported_count: 0,
        ignored_invalid_count: 0,
        last_updated: nowSec() - 5400,
        last_error: null,
      },
      {
        id: "hagezi-tif",
        name: "HaGeZi Threat Intelligence Feeds",
        url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt",
        enabled: true,
        rule_count: 312400,
        block_rule_count: 312400,
        allow_rule_count: 0,
        ignored_rule_count: 18,
        ignored_comment_count: 18,
        ignored_regex_count: 0,
        ignored_unsupported_count: 0,
        ignored_invalid_count: 0,
        last_updated: nowSec() - 7200,
        last_error: null,
      },
    ],
    blacklist: "! 自定义拦截与放行规则\n||ads.telemetry.example^\n@@||api.trusted.example^",
  };
}

function buildDemoTraffic(hours?: number) {
  const nowMin = Math.floor(Date.now() / 60000);
  const totalHours = hours && hours > 0 ? Math.min(hours, 720) : 720;
  const stepHours = totalHours > 72 ? 24 : 1;
  const count = Math.max(12, Math.floor(totalHours / stepHours));
  return Array.from({ length: count }, (_, idx) => {
    const queries = (stepHours === 24 ? 560 : 140) + Math.round(Math.sin(idx * 0.55) * 90 + (idx % 5) * 42);
    const blocked = Math.round(queries * (0.24 + (idx % 3) * 0.04));
    return {
      minute: nowMin - (count - 1 - idx) * stepHours * 60,
      queries,
      blocked,
      bytes: queries * 268,
    };
  });
}

function buildDemoLogs(): QueryLogRecord[] {
  const base = nowSec();
  return [
    {
      id: 1008,
      timestamp: base - 12,
      domain: "metrics.icloud.com",
      query_type: 65,
      query_class: 1,
      transport: "udp",
      response_source: "blocked",
      response: { code: 0, answer_count: 1, answers: [{ record_type: 1, value: "0.0.0.0", ttl: 60 }], truncated: false },
      client_ip: "127.0.0.1",
      blocked: true,
      forwarded: false,
      failed: false,
      upstream_server: null,
      upstream_duration_ms: null,
      processing_duration_ms: 0.32,
      error: null,
      matched_rule: "||metrics.icloud.com^",
      rule_source: "f:adguard-dns",
      rule_type: "domain",
      important_overrode: false,
      allowlist_rule: null,
    },
    {
      id: 1007,
      timestamp: base - 24,
      domain: "github.com",
      query_type: 1,
      query_class: 1,
      transport: "udp",
      response_source: "cache",
      response: { code: 0, answer_count: 1, answers: [{ record_type: 1, value: "20.205.243.166", ttl: 48 }], truncated: false },
      client_ip: "127.0.0.1",
      blocked: false,
      forwarded: false,
      failed: false,
      upstream_server: null,
      upstream_duration_ms: 0,
      processing_duration_ms: 0.18,
      error: null,
      matched_rule: null,
      rule_source: null,
      rule_type: null,
      important_overrode: false,
      allowlist_rule: null,
    },
    {
      id: 1006,
      timestamp: base - 38,
      domain: "nas.home.arpa",
      query_type: 1,
      query_class: 1,
      transport: "udp",
      response_source: "rewrite",
      response: { code: 0, answer_count: 1, answers: [{ record_type: 1, value: "192.168.1.10", ttl: 60 }], truncated: false },
      client_ip: "192.168.1.23",
      blocked: false,
      forwarded: false,
      failed: false,
      upstream_server: null,
      upstream_duration_ms: null,
      processing_duration_ms: 0.14,
      error: null,
      matched_rule: "nas.home.arpa 192.168.1.10",
      rule_source: "DNS 重写",
      rule_type: "rewrite",
      important_overrode: false,
      allowlist_rule: null,
    },
    {
      id: 1005,
      timestamp: base - 55,
      domain: "doubleclick.net",
      query_type: 1,
      query_class: 1,
      transport: "udp",
      response_source: "blocked",
      response: { code: 0, answer_count: 1, answers: [{ record_type: 1, value: "0.0.0.0", ttl: 60 }], truncated: false },
      client_ip: "192.168.1.50",
      blocked: true,
      forwarded: false,
      failed: false,
      upstream_server: null,
      upstream_duration_ms: null,
      processing_duration_ms: 0.25,
      error: null,
      matched_rule: "||doubleclick.net^",
      rule_source: "f:217heidai-adblockdns",
      rule_type: "domain",
      important_overrode: false,
      allowlist_rule: null,
    },
    {
      id: 1004,
      timestamp: base - 76,
      domain: "api.openai.com",
      query_type: 28,
      query_class: 1,
      transport: "udp",
      response_source: "upstream",
      response: { code: 0, answer_count: 2, answers: [{ record_type: 28, value: "2606:4700:4400::ac40:9b18", ttl: 120 }], truncated: false },
      client_ip: "192.168.1.88",
      blocked: false,
      forwarded: true,
      failed: false,
      upstream_server: "https://dns.alidns.com/dns-query",
      upstream_duration_ms: 19,
      processing_duration_ms: 21,
      error: null,
      matched_rule: null,
      rule_source: null,
      rule_type: null,
      important_overrode: false,
      allowlist_rule: null,
    },
    {
      id: 1003,
      timestamp: base - 110,
      domain: "broken.invalid.test",
      query_type: 1,
      query_class: 1,
      transport: "tcp",
      response_source: "upstream",
      response: { code: 2, answer_count: 0, answers: [], truncated: false },
      client_ip: "192.168.1.88",
      blocked: false,
      forwarded: true,
      failed: true,
      upstream_server: "tls://dns.quad9.net:853",
      upstream_duration_ms: 412,
      processing_duration_ms: 415,
      error: "SERVFAIL：DNSSEC 验证失败",
      matched_rule: null,
      rule_source: null,
      rule_type: null,
      important_overrode: false,
      allowlist_rule: null,
    },
  ];
}

const demoState = {
  config: buildDefaultConfig(),
  lastFilterTaskId: null as string | null,
  running: true,
  pausedUntil: null as number | null,
  windowsManaged: true,
  macosManaged: false,
  linuxManaged: true,
  webAuthenticated: false,
  logs: buildDemoLogs(),
};

function currentStatus(requestedHours?: number | null): RuntimeStatus {
  const paused = demoState.pausedUntil !== null && demoState.pausedUntil > nowSec();
  if (!paused) {
    demoState.pausedUntil = null;
  }
  const configured = demoState.config.statistics_retention_hours;
  const effectiveWindow =
    requestedHours === undefined || requestedHours === null
      ? configured
      : requestedHours === 0
        ? 0
        : configured > 0
          ? Math.min(requestedHours, configured)
          : requestedHours;
  return {
    running: demoState.running,
    protection_paused: paused,
    protection_paused_until: demoState.pausedUntil,
    listen_addr: `${demoState.config.listen_host}:${demoState.config.listen_port}`,
    upstream_dns: demoState.config.upstream_dns,
    summary: {
      block_rules: 503301,
      allow_rules: 2101,
      ignored_rules: 202,
      ignored_comment_rules: 194,
      ignored_regex_rules: 5,
      ignored_unsupported_rules: 3,
      ignored_invalid_rules: 0,
    },
    stats: {
      started_at: nowSec() - 18400,
      dashboard_started_at: nowSec() - 86400,
      dashboard_ended_at: nowSec(),
      queries: 18462,
      blocked: 5184,
      forwarded: 7940,
      failed: 14,
      access_denied_total: 2,
      rate_limited_total: 0,
      refused_any_total: 4,
      rebinding_blocked_total: 1,
      cname_cloaking_blocked_total: 19,
      dropped_udp_total: 0,
      invalid_query_total: 1,
      worker_queue_dropped_total: 0,
      persistence_queue_dropped_total: 0,
      upstream_task_queue_rejected_total: 0,
      tcp_connection_rejected_total: 0,
      cache_hits: 5338,
      cache_misses: 7940,
      runtime_cache_hits: 5338,
      runtime_cache_misses: 7940,
      cache_stale_hits: 92,
      cache_refresh_started: 92,
      cache_refresh_completed: 91,
      cache_refresh_failed: 1,
      cache_prefetch_started: 144,
      cache_prefetch_completed: 144,
      cache_prefetch_failed: 0,
      cache_insertions: 6812,
      cache_evictions: 320,
      cache_entries: 2480,
      cache_bytes: 1_842_176,
      security_events: [
        {
          event_type: "access_denied",
          protocol: "udp",
          client_ip: "203.0.113.45",
          reason: "客户端不在允许网段内",
          first_seen_at: nowSec() - 4200,
          last_seen_at: nowSec() - 1100,
          count: 2,
        },
      ],
      last_query: "metrics.icloud.com",
      last_blocked: "metrics.icloud.com",
      last_error: null,
      query_domains: {
        "github.com": 1842,
        "api.openai.com": 1410,
        "metrics.icloud.com": 980,
        "doubleclick.net": 760,
        "nas.home.arpa": 612,
      },
      blocked_domains: {
        "metrics.icloud.com": 980,
        "doubleclick.net": 760,
        "pagead2.googlesyndication.com": 544,
        "log-ingestion.tiktokv.com": 412,
        "telemetry.vortex.data.microsoft.com": 389,
      },
      client_requests: {
        "127.0.0.1": 9620,
        "192.168.1.23": 4210,
        "192.168.1.50": 2680,
        "192.168.1.88": 1952,
      },
      client_blocked: {
        "127.0.0.1": 2410,
        "192.168.1.23": 1420,
        "192.168.1.50": 982,
        "192.168.1.88": 372,
      },
      blocklist_hits: {
        "f:adguard-dns": 2412,
        "f:217heidai-adblockdns": 1894,
        "f:hagezi-tif": 812,
        "自定义规则": 66,
      },
      traffic: buildDemoTraffic(),
      traffic_totals: {
        client_bytes_in: 1_218_492,
        client_bytes_out: 3_764_210,
        upstream_bytes_out: 642_180,
        upstream_bytes_in: 1_982_440,
        cache_saved_bytes: 1_416_820,
      },
      domain_traffic: {
        "github.com": 612_480,
        "api.openai.com": 498_120,
        "metrics.icloud.com": 212_040,
      },
      client_traffic: {
        "127.0.0.1": 2_490_120,
        "192.168.1.23": 1_120_480,
        "192.168.1.50": 782_110,
        "192.168.1.88": 589_992,
      },
      upstream_requests: [
        { upstream: "https://dns.alidns.com/dns-query", requests: 4120 },
        { upstream: "https://doh.pub/dns-query", requests: 2510 },
        { upstream: "tls://dns.quad9.net:853", requests: 1310 },
      ],
      upstream_avg_latency: [
        { upstream: "https://dns.alidns.com/dns-query", avg_ms: 14 },
        { upstream: "https://doh.pub/dns-query", avg_ms: 18 },
        { upstream: "tls://dns.quad9.net:853", avg_ms: 36 },
      ],
    },
    error: null,
    stats_source: demoState.config.statistics_enabled ? "persisted" : "runtime",
    log_stats_window_hours: demoState.config.statistics_enabled ? effectiveWindow : null,
    log_stats_error: null,
  };
}

export function tryDemoInvoke<T>(command: string, args: Record<string, unknown>): Promise<T> | null {
  const mode = activePreviewMode();
  if (!mode) {
    return null;
  }

  const respond = <R>(value: R): Promise<T> => Promise.resolve(value as unknown as T);

  switch (command) {
    case "get_web_auth_state":
      return respond({ passwordConfigured: true, authenticated: demoState.webAuthenticated });
    case "web_auth_login":
    case "web_auth_setup":
      demoState.webAuthenticated = true;
      return respond(undefined);
    case "web_auth_logout":
      demoState.webAuthenticated = false;
      return respond(undefined);
    case "web_auth_change_password":
      return respond(undefined);
    case "get_web_version":
      return respond("0.3.3");
    case "get_platform_info": {
      const info: PlatformInfo = {
        os: mode === "macos" ? "macos" : mode === "web" ? "linux" : "windows",
        arch: mode === "macos" ? "aarch64" : "x86_64",
        app_version: "0.3.3",
        runtime_kind: mode === "web" ? "web_admin" : "desktop",
        lan_ipv4: ["192.168.1.12"],
        lan_ipv6: ["fd00::12"],
        interfaces: [
          {
            name: mode === "macos" ? "en0 (Wi-Fi)" : mode === "web" ? "eth0" : "WLAN",
            ipv4: ["192.168.1.12"],
            ipv6: ["fd00::12"],
            is_loopback: false,
            is_active: true,
          },
        ],
        capabilities: {
          background_service: mode !== "web",
          system_dns: true,
          autostart: mode !== "web",
          storage_migration: mode !== "web",
          updater: mode !== "web",
          web_auth: mode === "web",
        },
      };
      return respond(info);
    }
    case "get_protection_health": {
      const status = currentStatus();
      const managed =
        mode === "windows"
          ? demoState.windowsManaged
          : mode === "macos"
            ? demoState.macosManaged
            : demoState.linuxManaged;
      const health: ProtectionHealth = {
        observed_at: nowSec(),
        service_installed: true,
        service_running: true,
        service_ready: true,
        service_needs_repair: false,
        service_requires_approval: false,
        service_version: "0.3.3",
        expected_version: "0.3.3",
        dns_running: status.running,
        protection_paused: status.protection_paused,
        protection_paused_until: status.protection_paused_until,
        filters_enabled: demoState.config.use_filters,
        active_block_rules: status.summary.block_rules,
        active_allow_rules: status.summary.allow_rules,
        listen_addr: status.listen_addr,
        system_dns_supported: true,
        system_dns_managed: managed,
        system_dns_in_effect: managed,
        system_dns_conflict: false,
        last_error: null,
      };
      return respond(health);
    }
    case "get_config":
      return respond(structuredClone(demoState.config));
    case "save_config":
      demoState.config = structuredClone(args.config as AppConfig);
      return respond(currentStatus());
    case "get_status": {
      const requested =
        typeof args.statisticsHours === "number" ? args.statisticsHours : null;
      return respond(currentStatus(requested));
    }
    case "start_dns":
      demoState.running = true;
      return respond(currentStatus());
    case "stop_dns":
      demoState.running = false;
      return respond(currentStatus());
    case "pause_protection":
      demoState.pausedUntil = nowSec() + Number(args.durationSeconds ?? 300);
      return respond(currentStatus());
    case "resume_protection":
      demoState.pausedUntil = null;
      return respond(currentStatus());
    case "clear_dns_cache":
    case "clear_statistics":
    case "clear_security_events":
    case "clear_query_logs":
      return respond(currentStatus());
    case "clear_filter_cache":
      return respond({
        status: currentStatus(),
        removed_files: 4,
        removed_bytes: 8_420_000,
        message: "已清理 4 个规则编译缓存文件",
      });
    case "get_query_logs": {
      const search = String(args.search ?? "").toLowerCase();
      const filter = String(args.filter ?? "all");
      const domain = args.domain ? String(args.domain).toLowerCase() : null;
      const filtered = demoState.logs.filter((item) => {
        if (filter === "blocked" && !item.blocked) return false;
        if (filter === "failed" && !item.failed) return false;
        if (filter === "processed" && (item.blocked || item.failed)) return false;
        if (domain && item.domain.toLowerCase() !== domain) return false;
        if (
          search &&
          !item.domain.toLowerCase().includes(search) &&
          !(item.client_ip ?? "").toLowerCase().includes(search)
        ) {
          return false;
        }
        return true;
      });
      const page: QueryLogPage = {
        records: filtered,
        total: filtered.length,
        page: 1,
        page_size: 50,
        next_cursor: null,
      };
      return respond(page);
    }
    case "apply_query_log_rule": {
      const domain = String(args.domain ?? "");
      const action = String(args.action ?? "block");
      if (action === "rewrite") {
        demoState.config.dns_rewrites = `${demoState.config.dns_rewrites}\n${domain} ${String(args.target ?? "127.0.0.1")}`.trim();
      } else {
        const line = action === "allow" ? `@@||${domain}^` : `||${domain}^`;
        demoState.config.blacklist = `${demoState.config.blacklist}\n${line}`.trim();
      }
      return respond({
        status: currentStatus(),
        config: structuredClone(demoState.config),
        changed: true,
        message: `已更新 ${domain} 规则并热生效`,
      });
    }
    case "diagnose_dns": {
      const domain = String(args.domain ?? "example.com").trim() || "example.com";
      const queryType = String(args.queryType ?? "A").toUpperCase();
      const isBlocked = domain.includes("ads") || domain.includes("doubleclick") || domain.includes("metrics");
      const isRewrite = domain.endsWith(".home.arpa");
      const report: EnhancedDnsDiagnosticReport = {
        domain,
        normalized_domain: domain.toLowerCase(),
        query_type: queryType,
        mode: (args.mode as "preview" | "resolve") ?? "resolve",
        client_ip: (args.clientIp as string | null) ?? null,
        client_policy: "filter",
        client_policy_source: null,
        final_status: isRewrite ? "rewrite" : isBlocked ? "blocked" : "allowed",
        final_detail: isRewrite
          ? "命中本地 DNS 重写记录 192.168.1.10"
          : isBlocked
            ? "命中拦截规则 ||" + domain + "^（AdGuard DNS filter）"
            : "已通过上游解析并返回正常响应",
        matched_rule: isBlocked ? `||${domain}^` : null,
        rule_source: isBlocked ? "f:adguard-dns" : null,
        rule_type: isBlocked ? "domain" : null,
        allowlist_rule: null,
        important_overrode: false,
        route_source: domain.endsWith(".home.arpa") ? "domain_rule" : "global",
        route_rule: domain.endsWith(".home.arpa") ? "*.home.arpa => 192.168.1.1" : null,
        selected_upstreams: domain.endsWith(".home.arpa")
          ? ["192.168.1.1"]
          : ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
        cache_status: isBlocked || isRewrite ? "bypassed" : "miss",
        cache_ttl_remaining: null,
        steps: [
          { stage: "access_control", title: "访问控制检查", status: "pass", detail: "来源客户端允许查询", duration_ms: 0.05 },
          {
            stage: "rewrites",
            title: "本地 DNS 重写",
            status: isRewrite ? "match" : "skip",
            detail: isRewrite ? "命中静态重写 -> 192.168.1.10" : "未命中本地重写或 hosts",
            duration_ms: 0.08,
          },
          {
            stage: "filter_rules",
            title: "黑白名单规则引擎",
            status: isBlocked ? "block" : "pass",
            detail: isBlocked ? `命中 AdGuard DNS filter：||${domain}^` : "未命中拦截规则",
            duration_ms: 0.21,
          },
          {
            stage: "upstream_route",
            title: "上游分流决策",
            status: isBlocked || isRewrite ? "skip" : "match",
            detail: domain.endsWith(".home.arpa")
              ? "命中域名分流 *.home.arpa => 192.168.1.1"
              : "使用全局加密上游（负载均衡）",
            duration_ms: 0.04,
          },
          {
            stage: "upstream_forward",
            title: "上游解析与响应防护",
            status: isBlocked || isRewrite ? "skip" : "pass",
            detail: isBlocked || isRewrite ? "已在本地完成应答，未向上游发起请求" : "https://dns.alidns.com/dns-query 响应 NOERROR（DNSSEC AD）",
            duration_ms: isBlocked || isRewrite ? null : 14,
          },
        ],
        answers: isRewrite
          ? [{ record_type: 1, value: "192.168.1.10", ttl: 60 }]
          : isBlocked
            ? [{ record_type: 1, value: "0.0.0.0", ttl: 60 }]
            : [{ record_type: 1, value: "93.184.216.34", ttl: 300 }],
        response_code: 0,
        authenticated_data: !isBlocked && !isRewrite,
        upstreams: isBlocked || isRewrite
          ? []
          : [
              {
                upstream: "https://dns.alidns.com/dns-query",
                success: true,
                latency_ms: 14,
                response_code: 0,
                authenticated_data: true,
                answers: [{ record_type: 1, value: "93.184.216.34", ttl: 300 }],
                error: null,
              },
            ],
      };
      return respond(report);
    }
    case "get_client_insights": {
      const response: ClientInsightsResponse = {
        window_hours: Number(args.hours ?? 720),
        total_clients: 4,
        anonymized: demoState.config.anonymize_client_ip,
        clients: [
          {
            client_ip: "127.0.0.1",
            display_name: "本机电脑",
            name_source: "manual",
            queries: 9620,
            blocked: 2410,
            client_bytes: "2490120",
            upstream_bytes: "1084200",
            cache_saved_bytes: "782100",
            policy_profile: "filter",
            policy_source: null,
            policy_scheduled: false,
            access_status: "allowed",
          },
          {
            client_ip: "192.168.1.23",
            display_name: "客厅 Apple TV",
            name_source: "manual",
            queries: 4210,
            blocked: 1420,
            client_bytes: "1120480",
            upstream_bytes: "468900",
            cache_saved_bytes: "312400",
            policy_profile: "filter",
            policy_source: null,
            policy_scheduled: false,
            access_status: "allowed",
          },
          {
            client_ip: "192.168.1.50",
            display_name: "书房 iPad",
            name_source: "manual",
            queries: 2680,
            blocked: 982,
            client_bytes: "782110",
            upstream_bytes: "294120",
            cache_saved_bytes: "198420",
            policy_profile: "family",
            policy_source: "192.168.1.50",
            policy_scheduled: true,
            access_status: "allowed",
          },
          {
            client_ip: "192.168.1.88",
            display_name: "dev-workstation.lan",
            name_source: "ptr",
            queries: 1952,
            blocked: 372,
            client_bytes: "589992",
            upstream_bytes: "412880",
            cache_saved_bytes: "123900",
            policy_profile: "bypass",
            policy_source: "192.168.1.88",
            policy_scheduled: false,
            access_status: "allowed",
          },
        ],
      };
      return respond(response);
    }
    case "get_preset_catalog": {
      const catalog: PresetCatalog = {
        filters: [
          {
            id: "adguard-dns",
            name: "AdGuard DNS filter",
            category: "ads",
            url: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
            homepage: "https://github.com/AdguardTeam/HostlistsRegistry",
            description: "综合广告与常见追踪域名拦截，误杀率低，适合作为主过滤清单。",
            recommended: true,
          },
          {
            id: "217heidai-adblockdns",
            name: "217heidai AdBlock DNS",
            category: "regional",
            url: "https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockdns.txt",
            homepage: "https://github.com/217heidai/adblockfilters",
            description: "面向中文网络与国内应用广告优化的聚合去重规则清单。",
            recommended: true,
          },
          {
            id: "hagezi-tif",
            name: "HaGeZi Threat Intelligence Feeds",
            category: "security",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt",
            homepage: "https://github.com/hagezi/dns-blocklists",
            description: "高可信度恶意软件、钓鱼、僵尸网络与威胁情报域名拦截。",
            recommended: true,
          },
          {
            id: "hagezi-pro",
            name: "HaGeZi Multi PRO",
            category: "privacy",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/pro.txt",
            homepage: "https://github.com/hagezi/dns-blocklists",
            description: "更深度的广告、遥测、追踪器与垃圾域名防护清单。",
            recommended: false,
          },
          {
            id: "hagezi-nsfw",
            name: "HaGeZi NSFW",
            category: "family",
            url: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt",
            homepage: "https://github.com/hagezi/dns-blocklists",
            description: "过滤成人内容域名，适合家庭和儿童设备防护。",
            recommended: false,
          },
        ],
        upstreams: [
          {
            id: "alidns-doh",
            name: "阿里公共 DNS (DoH)",
            protocol: "doh",
            address: "https://dns.alidns.com/dns-query",
            bootstrap: ["223.5.5.5", "223.6.6.6"],
            region: "cn",
            privacy_note: "国内低延迟加密解析，支持 EDNS/IPv6。",
          },
          {
            id: "dnspod-doh",
            name: "腾讯 DNSPod (DoH)",
            protocol: "doh",
            address: "https://doh.pub/dns-query",
            bootstrap: ["119.29.29.29"],
            region: "cn",
            privacy_note: "国内稳定加密 DNS，适合搭配双上游负载均衡。",
          },
          {
            id: "cloudflare-doh",
            name: "Cloudflare 1.1.1.1 (DoH)",
            protocol: "doh",
            address: "https://cloudflare-dns.com/dns-query",
            bootstrap: ["1.1.1.1", "1.0.0.1"],
            region: "global",
            privacy_note: "全球 Anycast 网络，支持 DNSSEC 验证。",
          },
          {
            id: "quad9-dot",
            name: "Quad9 (DoT)",
            protocol: "dot",
            address: "tls://dns.quad9.net:853",
            bootstrap: ["9.9.9.9", "149.112.112.112"],
            region: "global",
            privacy_note: "瑞士隐私司法管辖，内置恶意域名阻断与 DNSSEC。",
          },
          {
            id: "adguard-doq",
            name: "AdGuard DNS (DoQ)",
            protocol: "doq",
            address: "quic://unfiltered.adguard-dns.com:853",
            bootstrap: ["94.140.14.140"],
            region: "global",
            privacy_note: "基于 QUIC 的无过滤加密上游，弱网下握手更快。",
          },
        ],
      };
      return respond(catalog);
    }
    case "analyze_custom_rules": {
      const lines = String(args.rules ?? "").split(/\r?\n/);
      let block = 0;
      let allow = 0;
      let comments = 0;
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("!") || trimmed.startsWith("#")) {
          if (trimmed) comments += 1;
        } else if (trimmed.startsWith("@@")) {
          allow += 1;
        } else {
          block += 1;
        }
      }
      const analysis: RuleAnalysis = {
        summary: {
          block_rules: block,
          allow_rules: allow,
          ignored_rules: comments,
          ignored_comment_rules: comments,
          ignored_regex_rules: 0,
          ignored_unsupported_rules: 0,
          ignored_invalid_rules: 0,
        },
        disabled_rules: 0,
        diagnostics: [],
      };
      return respond(analysis);
    }
    case "prepare_filter_update":
      return respond(String(args.taskId));
    case "update_filters":
      demoState.config = structuredClone(args.config as AppConfig);
      demoState.lastFilterTaskId = typeof args.taskId === "string" ? args.taskId : null;
      return respond({
        task_id: demoState.lastFilterTaskId,
        config_committed: true,
        status: currentStatus(),
        updated: demoState.config.filters.filter((f) => f.enabled).length,
        failed: 0,
        cancelled: 0,
        message: "已更新全部启用的过滤清单",
      });
    case "get_filter_update_progress":
    case "cancel_filter_update":
      return respond({
        running: false, total: 3, completed: 3, updated: 3, failed: 0, cancel_requested: false,
        last_finished_task_id: demoState.lastFilterTaskId,
        last_finished_config_committed: demoState.lastFilterTaskId !== null,
        last_finished_succeeded: demoState.lastFilterTaskId !== null,
        recent_tasks: demoState.lastFilterTaskId ? [{
          task_id: demoState.lastFilterTaskId, phase: "finished", config_committed: true,
          cancel_requested: false, succeeded: true,
        }] : [],
        closed_task_id: args.closeTicket && args.taskId !== demoState.lastFilterTaskId ? args.taskId : null,
      });
    case "get_storage_info": {
      const storage: StorageInfo = {
        current_path: mode === "macos" ? "/Library/Application Support/DnsBlackhole" : "C:\\ProgramData\\DnsBlackhole",
        default_path: mode === "macos" ? "/Library/Application Support/DnsBlackhole" : "C:\\ProgramData\\DnsBlackhole",
        pending_path: null,
        migration_error: null,
        is_default: true,
        database_bytes: 28_410_880,
        filter_cache_bytes: 12_914_688,
        total_bytes: 41_325_568,
      };
      return respond(storage);
    }
    case "detect_system_proxy":
      return respond("http://127.0.0.1:7897");
    case "get_windows_service_status": {
      const status: WindowsServiceStatus = {
        state: "running",
        installed: true,
        running: true,
        ready: true,
        ipcReady: true,
        expectedVersion: "0.3.3",
        serviceVersion: "0.3.3",
        needsRepair: false,
        diagnostic: null,
      };
      return respond(status);
    }
    case "install_windows_service":
      return respond({
        state: "running",
        installed: true,
        running: true,
        ready: true,
        ipcReady: true,
        expectedVersion: "0.3.3",
        serviceVersion: "0.3.3",
        needsRepair: false,
        diagnostic: null,
      });
    case "get_windows_system_dns_status": {
      const status: WindowsSystemDnsStatus = {
        managed: demoState.windowsManaged,
        inEffect: demoState.windowsManaged,
        adapters: ["WLAN"],
        activeAdapters: [
          {
            name: "WLAN",
            ipv4Servers: demoState.windowsManaged ? ["127.0.0.1"] : null,
            ipv6Servers: demoState.windowsManaged ? ["::1"] : null,
            backedUp: demoState.windowsManaged,
            inEffect: demoState.windowsManaged,
            usesLocalDns: demoState.windowsManaged,
          },
        ],
        backupAdapters: demoState.windowsManaged ? [{ name: "WLAN", ipv4Servers: null, ipv6Servers: null }] : [],
        restoreIpv4Automatic: true,
      };
      return respond(status);
    }
    case "take_over_windows_system_dns":
      demoState.windowsManaged = true;
      return tryDemoInvoke("get_windows_system_dns_status", {});
    case "restore_windows_system_dns":
    case "restore_windows_system_dns_with_fallback":
    case "replace_unmanaged_windows_system_dns":
      demoState.windowsManaged = false;
      return tryDemoInvoke("get_windows_system_dns_status", {});
    case "get_macos_service_status": {
      const status: MacosServiceStatus = {
        state: "enabled",
        enabled: true,
        requiresApproval: false,
        expectedVersion: "0.3.3",
        serviceVersion: "0.3.3",
        needsRepair: false,
        blockedByLaunchd: false,
        approvalReset: false,
      };
      return respond(status);
    }
    case "install_macos_service":
      return tryDemoInvoke("get_macos_service_status", {});
    case "get_macos_system_dns_status": {
      const status: MacosSystemDnsStatus = {
        supported: true,
        managed: demoState.macosManaged,
        inEffect: demoState.macosManaged,
        conflict: false,
        recoveryPending: false,
        message: demoState.macosManaged ? "已接管 Wi-Fi 系统 DNS（127.0.0.1 / ::1）" : "当前由系统默认网络管理 DNS",
        services: ["Wi-Fi"],
        activeServices: [
          {
            serviceId: "wifi-en0",
            name: "Wi-Fi",
            device: "en0",
            servers: demoState.macosManaged ? ["127.0.0.1", "::1"] : null,
            backedUp: demoState.macosManaged,
            inEffect: demoState.macosManaged,
            usesLocalDns: demoState.macosManaged,
            conflict: false,
          },
        ],
        backupServices: demoState.macosManaged ? [{ serviceId: "wifi-en0", name: "Wi-Fi", servers: null }] : [],
      };
      return respond(status);
    }
    case "take_over_macos_system_dns":
      demoState.macosManaged = true;
      return tryDemoInvoke("get_macos_system_dns_status", {});
    case "restore_macos_system_dns":
    case "restore_macos_system_dns_with_fallback":
      demoState.macosManaged = false;
      return tryDemoInvoke("get_macos_system_dns_status", {});
    case "get_linux_system_dns_status": {
      const status: LinuxSystemDnsStatus = {
        supported: true,
        desired: demoState.linuxManaged,
        effective: demoState.linuxManaged,
        pending: false,
        conflict: false,
        message: demoState.linuxManaged ? "系统 DNS 已接管至 127.0.0.1" : "未接管宿主 DNS",
        resolvConfTarget: "/etc/resolv.conf",
        resolvedActive: true,
      };
      return respond(status);
    }
    case "take_over_linux_system_dns":
      demoState.linuxManaged = true;
      return tryDemoInvoke("get_linux_system_dns_status", {});
    case "restore_linux_system_dns":
      demoState.linuxManaged = false;
      return tryDemoInvoke("get_linux_system_dns_status", {});
    case "set_tray_locale":
    case "set_tray_runtime_status":
    case "record_frontend_timing":
    case "open_macos_service_settings":
      return respond(undefined);
    default:
      return null;
  }
}
