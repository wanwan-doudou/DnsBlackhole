#![cfg_attr(
    all(
        feature = "desktop",
        not(feature = "system-service"),
        any(target_os = "linux", target_os = "macos")
    ),
    allow(dead_code)
)]

mod migration;
mod rules_spec;
mod validation;
pub(crate) use migration::*;
pub(crate) use rules_spec::*;
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU16, Ordering},
    thread,
    time::{Duration, Instant},
};
pub(crate) use validation::dns_rewrite_line;
use validation::*;

use serde::{Deserialize, Serialize};
#[cfg(all(feature = "desktop", not(any(target_os = "macos", windows))))]
use tauri::{AppHandle, Manager};

pub const CURRENT_CONFIG_SCHEMA_VERSION: u32 = 19;
pub(crate) const MAX_STATISTICS_RETENTION_HOURS: u32 = 24 * 365;
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESOLVED_UPSTREAM_ADDRESSES: usize = 16;
const MAX_FILTER_SIZE_MB: u32 = 256;
pub(crate) const BLOCKED_SERVICE_KEYS: &[&str] = &[
    "youtube",
    "tiktok",
    "instagram",
    "facebook",
    "x",
    "reddit",
    "twitch",
    "discord",
    "steam",
    "epic",
    "roblox",
];
const LEGACY_DEFAULT_RATE_LIMIT_PER_SECOND: u32 = 100;
// AdGuard 在 HostlistsRegistry 的 filters.json 里把 GitHub Pages 声明为官方 downloadUrl。
// 注意：默认值只作用于全新安装，已有配置里的订阅地址一律不改写——用户自己选的源由用户说了算。
const DEFAULT_ADGUARD_DNS_FILTER_URL: &str =
    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt";
// 以下三个清单都取上游仓库自己标注的原始地址（HaGeZi 的 README 把 GitHub 列为
// reference repository，217heidai 的表格把 raw 标为「原始链接」），不用任何加速镜像。
const DEFAULT_ADBLOCK_DNS_FILTER_URL: &str =
    "https://raw.githubusercontent.com/217heidai/adblockfilters/main/rules/adblockdns.txt";
const DEFAULT_HAGEZI_TIF_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/tif.txt";
const DEFAULT_HAGEZI_NSFW_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt";
const DEFAULT_HAGEZI_GAMBLING_URL: &str =
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/gambling.txt";
static BOOTSTRAP_QUERY_ID: AtomicU16 = AtomicU16::new(0x1234);

#[derive(Debug)]
pub(crate) enum ConfigReadError {
    Invalid(String),
    Future(u64),
}

impl std::fmt::Display for ConfigReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) => f.write_str(message),
            Self::Future(version) => write!(
                f,
                "配置版本 {version} 高于当前支持的版本 {CURRENT_CONFIG_SCHEMA_VERSION}"
            ),
        }
    }
}

fn supported_version(version: u64) -> Result<(), ConfigReadError> {
    if version > u64::from(CURRENT_CONFIG_SCHEMA_VERSION) {
        return Err(ConfigReadError::Future(version));
    }
    Ok(())
}

pub(crate) fn check_config_header(raw: &str) -> Result<(), ConfigReadError> {
    #[derive(Deserialize)]
    struct Header {
        #[serde(default)]
        schema_version: u64,
    }
    let header: Header =
        serde_json::from_str(raw).map_err(|e| ConfigReadError::Invalid(e.to_string()))?;
    supported_version(header.schema_version)
}

pub(crate) fn decode_config(raw: &str) -> Result<AppConfig, ConfigReadError> {
    check_config_header(raw)?;
    serde_json::from_str(raw).map_err(|e| ConfigReadError::Invalid(e.to_string()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    #[serde(default)]
    pub schema_version: u32,
    pub enabled: bool,
    #[serde(default = "default_use_filters")]
    pub use_filters: bool,
    pub listen_host: String,
    pub listen_port: u16,
    #[serde(default = "default_listen_ipv6")]
    pub listen_ipv6: bool,
    #[serde(default = "default_listen_ipv6_host")]
    pub listen_ipv6_host: String,
    pub upstream_dns: String,
    #[serde(default)]
    pub fallback_dns: String,
    #[serde(default = "default_bootstrap_dns")]
    pub bootstrap_dns: String,
    #[serde(default)]
    pub upstream_mode: UpstreamMode,
    #[serde(default)]
    pub dnssec_enabled: bool,
    #[serde(default)]
    pub domain_upstream_rules: String,
    #[serde(default)]
    pub client_upstream_rules: String,
    #[serde(default)]
    pub client_filtering_rules: String,
    #[serde(default)]
    pub client_policy_groups: String,
    #[serde(default = "default_family_safe_search")]
    pub family_safe_search: bool,
    #[serde(default = "default_family_blocked_services")]
    pub family_blocked_services: String,
    #[serde(default = "default_allowed_clients")]
    pub allowed_clients: String,
    #[serde(default)]
    pub blocked_clients: String,
    #[serde(default = "default_rate_limit_per_second")]
    pub rate_limit_per_second: u32,
    #[serde(default = "default_refuse_any")]
    pub refuse_any: bool,
    #[serde(default = "default_filter_update_interval_hours")]
    pub filter_update_interval_hours: u32,
    #[serde(default = "default_filter_max_size_mb")]
    pub filter_max_size_mb: u32,
    #[serde(default)]
    pub filter_proxy_mode: FilterProxyMode,
    #[serde(default)]
    pub filter_proxy_url: String,
    #[serde(default)]
    pub filter_system_proxy_url: String,
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default = "default_query_log_enabled")]
    pub query_log_enabled: bool,
    #[serde(default)]
    pub anonymize_client_ip: bool,
    #[serde(default = "default_launch_at_startup")]
    pub launch_at_startup: bool,
    #[serde(default = "default_query_log_retention_hours")]
    pub query_log_retention_hours: u32,
    #[serde(default = "default_statistics_enabled")]
    pub statistics_enabled: bool,
    #[serde(default = "default_statistics_retention_hours")]
    pub statistics_retention_hours: u32,
    #[serde(default = "default_security_event_retention_hours")]
    pub security_event_retention_hours: u32,
    /// 是否把系统 hosts 文件并入 DNS 重写。默认关闭：开启会静默改变解析结果。
    #[serde(default)]
    pub system_hosts_enabled: bool,
    #[serde(default = "default_dns_cache_enabled")]
    pub dns_cache_enabled: bool,
    #[serde(default = "default_dns_cache_size")]
    pub dns_cache_size: usize,
    #[serde(default = "default_dns_cache_min_ttl")]
    pub dns_cache_min_ttl: u32,
    #[serde(default = "default_dns_cache_max_ttl")]
    pub dns_cache_max_ttl: u32,
    #[serde(default = "default_dns_cache_optimistic")]
    pub dns_cache_optimistic: bool,
    #[serde(default = "default_dns_cache_optimistic_max_stale_seconds")]
    pub dns_cache_optimistic_max_stale_seconds: u32,
    #[serde(default = "default_dns_cache_prefetch_enabled")]
    pub dns_cache_prefetch_enabled: bool,
    #[serde(default = "default_dns_cache_prefetch_hit_threshold")]
    pub dns_cache_prefetch_hit_threshold: u32,
    #[serde(default = "default_runtime_watchdog_enabled")]
    pub runtime_watchdog_enabled: bool,
    #[serde(default = "default_runtime_watchdog_interval_seconds")]
    pub runtime_watchdog_interval_seconds: u64,
    #[serde(default)]
    pub monitoring_api_enabled: bool,
    #[serde(default = "default_monitoring_api_listen_host")]
    pub monitoring_api_listen_host: String,
    #[serde(default = "default_monitoring_api_port")]
    pub monitoring_api_port: u16,
    #[serde(default)]
    pub monitoring_api_token: String,
    /// Web 管理会话的空闲超时（分钟）。会话还有一个不可配置的绝对上限，见 `web_auth`。
    /// 只影响 Linux 的 Web 管理后台，桌面版不引入登录。
    #[serde(default = "default_web_admin_session_idle_minutes")]
    pub web_admin_session_idle_minutes: u32,
    /// 是否给 Web 管理会话 Cookie 加 `Secure`。默认关闭：直接用 http 访问局域网地址时
    /// 加上它会让浏览器丢弃 Cookie，直接登不上。由反向代理终止 TLS 时手工打开——
    /// 不去信任 `X-Forwarded-Proto`，那个头任何能连到管理端口的客户端都能伪造。
    #[serde(default)]
    pub web_admin_secure_cookie: bool,
    #[serde(default)]
    pub blocking_mode: BlockingMode,
    #[serde(default = "default_blocking_response_ttl")]
    pub blocking_response_ttl: u32,
    #[serde(default)]
    pub blocking_custom_ipv4: String,
    #[serde(default)]
    pub blocking_custom_ipv6: String,
    #[serde(default = "default_rebinding_protection_enabled")]
    pub rebinding_protection_enabled: bool,
    #[serde(default = "default_rebinding_allowed_domains")]
    pub rebinding_allowed_domains: String,
    #[serde(default = "default_cname_cloaking_enabled")]
    pub cname_cloaking_enabled: bool,
    /// 是否把私有地址的反查（in-addr.arpa / ip6.arpa）留在本地应答。
    /// 默认开启：转发这类查询会把内网网段逐个泄漏给公共上游。
    /// 需要让内网 DNS 解析反查时，用"域名分流上游"把 in-addr.arpa 显式指向内网服务器即可。
    #[serde(default = "default_private_reverse_dns_enabled")]
    pub private_reverse_dns_enabled: bool,
    #[serde(default)]
    pub dns_rewrites: String,
    #[serde(default)]
    pub client_names: String,
    #[serde(default)]
    pub query_log_ignored_domains: String,
    #[serde(default)]
    pub statistics_ignored_domains: String,
    #[serde(default = "default_filters")]
    pub filters: Vec<FilterSubscription>,
    #[serde(default = "default_custom_rules")]
    pub blacklist: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockingMode {
    #[default]
    NullIp,
    Nxdomain,
    Refused,
    CustomIp,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamMode {
    #[default]
    LoadBalance,
    ParallelRequests,
    FastestAddr,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FilterProxyMode {
    #[default]
    System,
    Direct,
    Custom,
}

#[derive(Debug, Clone)]
pub enum UpstreamServer {
    Udp(SocketAddr),
    UdpHostname { hostname: String, port: u16 },
    Doh(String),
    Tls { hostname: String, port: u16 },
    Quic { hostname: String, port: u16 },
}

#[derive(Debug, Clone)]
pub(crate) struct DomainUpstreamRuleSpec {
    pub(crate) pattern: String,
    pub(crate) include_subdomains: bool,
    pub(crate) upstreams: Vec<UpstreamServer>,
}

#[derive(Debug, Clone)]
pub(crate) struct ClientUpstreamRuleSpec {
    pub(crate) network: String,
    pub(crate) upstreams: Vec<UpstreamServer>,
}

#[derive(Debug, Clone)]
pub(crate) struct ClientFilteringRuleSpec {
    pub(crate) network: String,
    pub(crate) profile: String,
    pub(crate) schedule: Option<ClientScheduleSpec>,
}

#[derive(Debug, Clone)]
pub(crate) struct ClientPolicyGroupSpec {
    pub(crate) name: String,
    pub(crate) bypass: bool,
    pub(crate) safe_search: bool,
    pub(crate) blocked_services: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientScheduleSpec {
    pub(crate) weekdays: [bool; 7],
    pub(crate) start_minute: u16,
    pub(crate) end_minute: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct FilterSubscription {
    pub id: String,
    pub name: String,
    pub url: String,
    pub enabled: bool,
    pub rule_count: usize,
    #[serde(default)]
    pub block_rule_count: usize,
    #[serde(default)]
    pub allow_rule_count: usize,
    #[serde(default)]
    pub ignored_rule_count: usize,
    #[serde(default)]
    pub ignored_comment_count: usize,
    #[serde(default)]
    pub ignored_regex_count: usize,
    #[serde(default)]
    pub ignored_unsupported_count: usize,
    #[serde(default)]
    pub ignored_invalid_count: usize,
    pub last_updated: Option<u64>,
    pub last_error: Option<String>,
}

impl Default for FilterSubscription {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            enabled: true,
            rule_count: 0,
            block_rule_count: 0,
            allow_rule_count: 0,
            ignored_rule_count: 0,
            ignored_comment_count: 0,
            ignored_regex_count: 0,
            ignored_unsupported_count: 0,
            ignored_invalid_count: 0,
            last_updated: None,
            last_error: None,
        }
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_CONFIG_SCHEMA_VERSION,
            enabled: true,
            use_filters: default_use_filters(),
            listen_host: default_listen_host(),
            listen_port: default_listen_port(),
            listen_ipv6: default_listen_ipv6(),
            listen_ipv6_host: default_listen_ipv6_host(),
            upstream_dns: default_upstream_dns(),
            fallback_dns: default_fallback_dns(),
            bootstrap_dns: default_bootstrap_dns(),
            upstream_mode: UpstreamMode::default(),
            dnssec_enabled: false,
            domain_upstream_rules: String::new(),
            client_upstream_rules: String::new(),
            client_filtering_rules: String::new(),
            client_policy_groups: String::new(),
            family_safe_search: default_family_safe_search(),
            family_blocked_services: default_family_blocked_services(),
            allowed_clients: default_allowed_clients(),
            blocked_clients: String::new(),
            rate_limit_per_second: default_rate_limit_per_second(),
            refuse_any: default_refuse_any(),
            filter_update_interval_hours: default_filter_update_interval_hours(),
            filter_max_size_mb: default_filter_max_size_mb(),
            filter_proxy_mode: FilterProxyMode::default(),
            filter_proxy_url: String::new(),
            filter_system_proxy_url: String::new(),
            allow_insecure_http: false,
            query_log_enabled: default_query_log_enabled(),
            anonymize_client_ip: false,
            launch_at_startup: default_launch_at_startup(),
            query_log_retention_hours: default_query_log_retention_hours(),
            statistics_enabled: default_statistics_enabled(),
            statistics_retention_hours: default_statistics_retention_hours(),
            security_event_retention_hours: default_security_event_retention_hours(),
            system_hosts_enabled: false,
            dns_cache_enabled: default_dns_cache_enabled(),
            dns_cache_size: default_dns_cache_size(),
            dns_cache_min_ttl: default_dns_cache_min_ttl(),
            dns_cache_max_ttl: default_dns_cache_max_ttl(),
            dns_cache_optimistic: default_dns_cache_optimistic(),
            dns_cache_optimistic_max_stale_seconds: default_dns_cache_optimistic_max_stale_seconds(
            ),
            dns_cache_prefetch_enabled: default_dns_cache_prefetch_enabled(),
            dns_cache_prefetch_hit_threshold: default_dns_cache_prefetch_hit_threshold(),
            runtime_watchdog_enabled: default_runtime_watchdog_enabled(),
            runtime_watchdog_interval_seconds: default_runtime_watchdog_interval_seconds(),
            monitoring_api_enabled: false,
            monitoring_api_listen_host: default_monitoring_api_listen_host(),
            monitoring_api_port: default_monitoring_api_port(),
            monitoring_api_token: String::new(),
            web_admin_session_idle_minutes: default_web_admin_session_idle_minutes(),
            web_admin_secure_cookie: false,
            blocking_mode: BlockingMode::default(),
            blocking_response_ttl: default_blocking_response_ttl(),
            blocking_custom_ipv4: String::new(),
            blocking_custom_ipv6: String::new(),
            rebinding_protection_enabled: default_rebinding_protection_enabled(),
            rebinding_allowed_domains: default_rebinding_allowed_domains(),
            cname_cloaking_enabled: default_cname_cloaking_enabled(),
            private_reverse_dns_enabled: default_private_reverse_dns_enabled(),
            dns_rewrites: String::new(),
            client_names: String::new(),
            query_log_ignored_domains: String::new(),
            statistics_ignored_domains: String::new(),
            filters: default_filters(),
            blacklist: default_custom_rules(),
        }
    }
}

impl AppConfig {
    pub fn listen_socket_addr(&self) -> Result<SocketAddr, String> {
        let host = self.listen_host.trim();
        if host.is_empty() {
            return Err("监听地址不能为空".into());
        }
        if self.listen_port == 0 {
            return Err("监听端口必须大于 0".into());
        }

        let ip: IpAddr = host
            .parse()
            .map_err(|_| "监听地址必须是 IP 地址，例如 127.0.0.1 或 0.0.0.0".to_string())?;
        Ok(SocketAddr::new(ip, self.listen_port))
    }

    pub fn listen_socket_addrs(&self) -> Result<Vec<SocketAddr>, String> {
        let ipv4_addr = self.listen_socket_addr()?;
        if !self.listen_ipv6 {
            return Ok(vec![ipv4_addr]);
        }
        if !ipv4_addr.is_ipv4() {
            return Err("启用 IPv6 双监听时，监听地址必须填写 IPv4 地址".into());
        }

        let ipv6_host = self.listen_ipv6_host.trim();
        if ipv6_host.is_empty() {
            return Err("启用 IPv6 监听时，IPv6 监听地址不能为空".into());
        }
        let ipv6_addr = ipv6_host
            .parse::<Ipv6Addr>()
            .map_err(|_| "IPv6 监听地址必须是 IPv6 地址，例如 ::、::1 或 fd00::1".to_string())?;

        Ok(vec![
            ipv4_addr,
            SocketAddr::new(IpAddr::V6(ipv6_addr), self.listen_port),
        ])
    }

    pub fn upstream_servers(&self) -> Result<Vec<UpstreamServer>, String> {
        parse_upstream_servers(&self.upstream_dns, self.allow_insecure_http)
    }

    pub fn fallback_servers(&self) -> Result<Vec<UpstreamServer>, String> {
        parse_optional_upstream_servers(&self.fallback_dns, self.allow_insecure_http)
    }

    pub(crate) fn bootstrap_servers(&self) -> Result<Vec<SocketAddr>, String> {
        parse_bootstrap_servers(&self.bootstrap_dns)
    }

    pub(crate) fn domain_upstream_rule_specs(&self) -> Result<Vec<DomainUpstreamRuleSpec>, String> {
        parse_domain_upstream_rules(&self.domain_upstream_rules, self.allow_insecure_http)
    }

    pub(crate) fn client_upstream_rule_specs(&self) -> Result<Vec<ClientUpstreamRuleSpec>, String> {
        parse_client_upstream_rules(&self.client_upstream_rules, self.allow_insecure_http)
    }

    pub(crate) fn client_filtering_rule_specs(
        &self,
    ) -> Result<Vec<ClientFilteringRuleSpec>, String> {
        parse_client_filtering_rules(&self.client_filtering_rules)
    }

    pub(crate) fn client_policy_group_specs(&self) -> Result<Vec<ClientPolicyGroupSpec>, String> {
        parse_client_policy_groups(&self.client_policy_groups)
    }

    pub(crate) fn family_blocked_service_names(&self) -> Result<Vec<String>, String> {
        parse_blocked_services(&self.family_blocked_services, "家庭策略")
    }
}

fn default_use_filters() -> bool {
    true
}

fn default_listen_host() -> String {
    "0.0.0.0".into()
}

fn default_listen_port() -> u16 {
    53
}

fn default_listen_ipv6() -> bool {
    true
}

fn default_listen_ipv6_host() -> String {
    Ipv6Addr::UNSPECIFIED.to_string()
}

fn default_filter_update_interval_hours() -> u32 {
    12
}

fn default_filter_max_size_mb() -> u32 {
    // 仅作为防御性上限：HaGeZi TIF 完整版已经 45 MB 且仍在增长，留足余量，
    // 真正异常的响应由 MAX_FILTER_SIZE_MB(256) 兜底。已有配置不会被升级改写。
    200
}

fn default_query_log_enabled() -> bool {
    true
}

fn default_family_safe_search() -> bool {
    true
}

fn default_family_blocked_services() -> String {
    "youtube,tiktok,instagram,facebook,x,reddit,twitch,discord,steam,epic,roblox".into()
}

fn default_monitoring_api_listen_host() -> String {
    "127.0.0.1".into()
}

fn default_web_admin_session_idle_minutes() -> u32 {
    60
}

fn default_monitoring_api_port() -> u16 {
    9095
}

fn default_launch_at_startup() -> bool {
    false
}

fn default_query_log_retention_hours() -> u32 {
    90 * 24
}

fn default_statistics_enabled() -> bool {
    true
}

fn default_statistics_retention_hours() -> u32 {
    30 * 24
}

fn default_security_event_retention_hours() -> u32 {
    30 * 24
}

fn default_dns_cache_enabled() -> bool {
    true
}

fn default_dns_cache_size() -> usize {
    16 * 1024 * 1024
}

fn default_dns_cache_min_ttl() -> u32 {
    60
}

fn default_dns_cache_max_ttl() -> u32 {
    24 * 3600
}

fn default_dns_cache_optimistic() -> bool {
    true
}

fn default_dns_cache_optimistic_max_stale_seconds() -> u32 {
    12 * 3600
}

fn default_dns_cache_prefetch_enabled() -> bool {
    true
}

fn default_dns_cache_prefetch_hit_threshold() -> u32 {
    10
}

fn default_blocking_response_ttl() -> u32 {
    60
}

fn default_rebinding_protection_enabled() -> bool {
    true
}

fn default_rebinding_allowed_domains() -> String {
    ["localhost", "local", "lan", "home.arpa"].join("\n")
}

fn default_cname_cloaking_enabled() -> bool {
    true
}

fn default_private_reverse_dns_enabled() -> bool {
    true
}

fn default_upstream_dns() -> String {
    [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query",
        "223.5.5.5",
        "119.29.29.29",
    ]
    .join("\n")
}

fn default_fallback_dns() -> String {
    // 与主上游（阿里/腾讯）基础设施错开的国内服务，国内网络下才起得到兜底作用
    ["114.114.114.114", "180.76.76.76"].join("\n")
}

fn default_bootstrap_dns() -> String {
    ["223.5.5.5", "119.29.29.29"].join("\n")
}

fn default_allowed_clients() -> String {
    [
        "127.0.0.0/8",
        "::1/128",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "fc00::/7",
        "fe80::/10",
    ]
    .join("\n")
}

fn default_rate_limit_per_second() -> u32 {
    2_000
}

fn default_refuse_any() -> bool {
    true
}

fn default_runtime_watchdog_enabled() -> bool {
    true
}

fn default_runtime_watchdog_interval_seconds() -> u64 {
    30
}

pub fn default_filters() -> Vec<FilterSubscription> {
    vec![
        FilterSubscription {
            id: "adguard-dns-filter".into(),
            name: "AdGuard DNS filter".into(),
            url: DEFAULT_ADGUARD_DNS_FILTER_URL.into(),
            ..FilterSubscription::default()
        },
        FilterSubscription {
            id: "adblock-dns-filters".into(),
            name: "AdBlock DNS Filters".into(),
            url: DEFAULT_ADBLOCK_DNS_FILTER_URL.into(),
            ..FilterSubscription::default()
        },
        FilterSubscription {
            id: "hagezi-tif".into(),
            name: "HaGeZi Threat Intelligence Feeds".into(),
            url: DEFAULT_HAGEZI_TIF_URL.into(),
            ..FilterSubscription::default()
        },
        FilterSubscription {
            id: "hagezi-nsfw".into(),
            name: "HaGeZi NSFW".into(),
            url: DEFAULT_HAGEZI_NSFW_URL.into(),
            ..FilterSubscription::default()
        },
        FilterSubscription {
            id: "hagezi-gambling".into(),
            name: "HaGeZi Gambling".into(),
            url: DEFAULT_HAGEZI_GAMBLING_URL.into(),
            ..FilterSubscription::default()
        },
    ]
}

fn default_custom_rules() -> String {
    "! 自定义规则会和启用的远程清单一起生效\n||example-blocked.local^".into()
}

#[cfg(all(feature = "desktop", not(any(target_os = "macos", windows))))]
fn config_path(app: &AppHandle) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|dir| dir.join("config.json"))
}

fn filter_cache_path(data_dir: &Path, id: &str) -> PathBuf {
    crate::storage::filters_dir(data_dir).join(format!("{id}.txt"))
}

#[cfg(any(test, all(feature = "desktop", not(any(target_os = "macos", windows)))))]
fn backup_path(path: &Path) -> PathBuf {
    path.with_file_name("config.json.bak")
}

#[cfg(any(test, all(feature = "desktop", not(any(target_os = "macos", windows)))))]
fn read_config_file(path: &Path) -> Result<AppConfig, ConfigReadError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        ConfigReadError::Invalid(format!("读取配置文件失败：{}：{e}", path.display()))
    })?;
    let mut config = decode_config(&raw)?;
    migrate_config(&mut config, None).map_err(ConfigReadError::Invalid)?;
    config.validate().map_err(ConfigReadError::Invalid)?;
    Ok(config)
}

#[cfg(all(feature = "desktop", not(any(target_os = "macos", windows))))]
pub fn load(app: &AppHandle) -> Result<AppConfig, String> {
    let Some(path) = config_path(app) else {
        return Err("无法获取配置目录".into());
    };

    load_config_path(&path)
}

#[cfg(any(test, all(feature = "desktop", not(any(target_os = "macos", windows)))))]
fn load_config_path(path: &Path) -> Result<AppConfig, String> {
    if !path
        .try_exists()
        .map_err(|e| format!("检查配置路径失败：{e}"))?
    {
        return Ok(AppConfig::default());
    }

    match read_config_file(path) {
        Ok(config) => Ok(config),
        Err(e @ ConfigReadError::Future(_)) => Err(e.to_string()),
        Err(ConfigReadError::Invalid(primary_error)) => {
            let backup = backup_path(path);
            if backup.exists() {
                read_config_file(&backup).map_err(|backup_error| {
                    format!("{primary_error}；备份配置也无法恢复：{backup_error}")
                })
            } else {
                Err(primary_error)
            }
        }
    }
}

pub fn read_filter_cache(data_dir: &Path, id: &str) -> Result<Option<String>, String> {
    let path = filter_cache_path(data_dir, id);
    if !path.exists() {
        return Ok(None);
    }
    fs::read_to_string(&path)
        .map(Some)
        .map_err(|e| format!("读取清单缓存失败：{}：{e}", path.display()))
}

pub fn write_filter_cache(data_dir: &Path, id: &str, content: &str) -> Result<(), String> {
    let dir = crate::storage::filters_dir(data_dir);
    fs::create_dir_all(&dir).map_err(|e| format!("创建清单缓存目录失败：{e}"))?;
    let path = filter_cache_path(data_dir, id);
    write_file_atomically(&dir, &path, content.as_bytes())
        .map_err(|e| format!("写入清单缓存失败：{}：{e}", path.display()))
}

pub fn remove_filter_cache(data_dir: &Path, id: &str) -> Result<(), String> {
    let path = filter_cache_path(data_dir, id);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("删除清单缓存失败：{}：{error}", path.display())),
    }
}

fn write_file_atomically(dir: &Path, path: &Path, content: &[u8]) -> Result<(), String> {
    let tmp_path = path.with_file_name(format!(
        "{}.{}.tmp",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("filter"),
        std::process::id()
    ));
    let result = (|| {
        let mut file = File::create(&tmp_path)
            .map_err(|e| format!("创建临时文件失败：{}：{e}", tmp_path.display()))?;
        file.write_all(content)
            .map_err(|e| format!("写入临时文件失败：{}：{e}", tmp_path.display()))?;
        file.sync_all()
            .map_err(|e| format!("同步临时文件失败：{}：{e}", tmp_path.display()))?;
        drop(file);

        replace_file(&tmp_path, path)?;
        sync_directory(dir);
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    result
}

#[cfg(windows)]
fn replace_file(from: &Path, to: &Path) -> Result<(), String> {
    use std::{ffi::OsStr, os::windows::ffi::OsStrExt};
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    let from = wide(from.as_os_str());
    let to = wide(to.as_os_str());
    let result = unsafe {
        MoveFileExW(
            from.as_ptr(),
            to.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };

    if result == 0 {
        Err(std::io::Error::last_os_error().to_string())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file(from: &Path, to: &Path) -> Result<(), String> {
    fs::rename(from, to).map_err(|e| e.to_string())
}

fn sync_directory(dir: &Path) {
    if let Ok(file) = File::open(dir) {
        let _ = file.sync_all();
    }
}

/// 只拼接远程清单，不含自定义规则。编译缓存以这一段为单位，
/// 自定义规则的改动才不会让数百万条清单规则的编译结果失效。
/// 规则来源标记里清单 ID 的前缀。
///
/// 统计和查询日志都按这个标记关联清单。用 ID 而不是名称，改名才不会把历史
/// 切成两段；内置来源（自定义规则、重绑定防护等）没有 ID，直接用原文。
pub const FILTER_SOURCE_PREFIX: &str = "f:";

/// 拼出清单的来源标记，例如 `f:custom-1758012345-123`。
pub fn filter_source_tag(filter_id: &str) -> String {
    format!("{FILTER_SOURCE_PREFIX}{filter_id}")
}

pub fn build_remote_rules(data_dir: &Path, config: &AppConfig) -> String {
    if !config.use_filters {
        return String::new();
    }

    let mut rules = String::new();

    for filter in &config.filters {
        if !filter.enabled {
            continue;
        }
        if let Ok(Some(content)) = read_filter_cache(data_dir, &filter.id) {
            let source = serde_json::to_string(&filter_source_tag(&filter.id))
                .unwrap_or_else(|_| "\"未知清单\"".into());
            if !rules.is_empty() {
                rules.push('\n');
            }
            rules.push_str("! dnsblackhole-source:");
            rules.push_str(&source);
            rules.push('\n');
            rules.push_str(&content);
        }
    }

    rules
}

pub fn build_effective_rules(data_dir: &Path, config: &AppConfig) -> String {
    if !config.use_filters {
        return String::new();
    }

    let mut rules = build_remote_rules(data_dir, config);

    if !config.blacklist.trim().is_empty() {
        if !rules.is_empty() {
            rules.push('\n');
        }
        rules.push_str("! dnsblackhole-source:\"自定义规则\"\n");
        rules.push_str(&config.blacklist);
    }

    rules
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multiline_upstream_servers() {
        let servers = parse_upstream_servers(
            "https://dns.alidns.com/dns-query\n223.5.5.5\n119.29.29.29:53",
            false,
        )
        .expect("upstreams should parse");

        assert_eq!(servers.len(), 3);
        assert!(matches!(servers[0], UpstreamServer::Doh(_)));
        assert!(matches!(servers[1], UpstreamServer::Udp(_)));
        assert!(matches!(servers[2], UpstreamServer::Udp(_)));
    }

    #[test]
    fn keeps_hostname_upstream_unresolved_until_runtime_start() {
        let server = parse_upstream_server("dns.example.test:5353", false)
            .expect("hostname upstream should parse without network access");

        assert!(matches!(
            server,
            UpstreamServer::UdpHostname { hostname, port }
                if hostname == "dns.example.test" && port == 5353
        ));
    }

    #[test]
    fn parses_dot_and_doq_upstreams_with_secure_defaults() {
        let dot = parse_upstream_server("tls://dns.example.test", false)
            .expect("DoT upstream should parse");
        let doq = parse_upstream_server("quic://dns.example.test:8853", false)
            .expect("DoQ upstream should parse");

        assert!(matches!(
            dot,
            UpstreamServer::Tls { hostname, port }
                if hostname == "dns.example.test" && port == 853
        ));
        assert!(matches!(
            doq,
            UpstreamServer::Quic { hostname, port }
                if hostname == "dns.example.test" && port == 8853
        ));
        assert!(parse_upstream_server("tls://1.1.1.1", false).is_err());
        assert!(parse_upstream_server("quic://dns.example.test/dns-query", false).is_err());
    }

    #[test]
    fn dnssec_rejects_insecure_doh_upstreams() {
        let config = AppConfig {
            upstream_dns: "http://dns.example.test/dns-query".into(),
            allow_insecure_http: true,
            dnssec_enabled: true,
            ..AppConfig::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn parses_all_bootstrap_addresses_from_response() {
        let query = build_dns_query("dns.example.test", 1).expect("query should build");
        let mut response = query.clone();
        response[2] = 0x81;
        response[3] = 0x80;
        response[6..8].copy_from_slice(&2_u16.to_be_bytes());
        for octets in [[192, 0, 2, 1], [192, 0, 2, 2]] {
            response.extend_from_slice(&[0xc0, 0x0c]);
            response.extend_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&60_u32.to_be_bytes());
            response.extend_from_slice(&4_u16.to_be_bytes());
            response.extend_from_slice(&octets);
        }

        let ips = parse_bootstrap_ip_response(&response, &query, 1)
            .expect("all bootstrap addresses should parse");

        assert_eq!(
            ips,
            [
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "192.0.2.2".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn resolves_a_and_aaaa_with_the_same_bootstrap_server() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("mock bootstrap should bind");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("mock timeout should configure");
        let server = socket.local_addr().unwrap();
        let responder = thread::spawn(move || {
            for _ in 0..2 {
                let mut buffer = [0_u8; 512];
                let (len, peer) = socket
                    .recv_from(&mut buffer)
                    .expect("mock bootstrap should receive query");
                let query = &buffer[..len];
                let qtype = read_u16(query, len - 4).expect("query type should exist");
                let mut response = query.to_vec();
                response[2] = 0x81;
                response[3] = 0x80;
                response[6..8].copy_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&[0xc0, 0x0c]);
                response.extend_from_slice(&qtype.to_be_bytes());
                response.extend_from_slice(&1_u16.to_be_bytes());
                response.extend_from_slice(&60_u32.to_be_bytes());
                if qtype == 1 {
                    response.extend_from_slice(&4_u16.to_be_bytes());
                    response.extend_from_slice(&[192, 0, 2, 10]);
                } else {
                    response.extend_from_slice(&16_u16.to_be_bytes());
                    response.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                }
                socket
                    .send_to(&response, peer)
                    .expect("mock bootstrap should send response");
            }
        });

        let addrs = resolve_hostname_with_bootstrap("dns.example.test", 443, server)
            .expect("A and AAAA should resolve");
        responder.join().expect("mock bootstrap should finish");

        assert_eq!(
            addrs,
            [
                "192.0.2.10:443".parse().unwrap(),
                "[::1]:443".parse().unwrap()
            ]
        );
    }

    #[test]
    fn runtime_bootstrap_resolution_respects_shared_deadline() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").expect("blackhole bootstrap should bind");
        let server = blackhole.local_addr().unwrap();
        let started = Instant::now();

        let result = resolve_hostname_socket_addrs_until(
            "dns.example.test",
            443,
            &[server, server],
            started + Duration::from_millis(150),
        );

        assert!(result.is_err());
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "多个 bootstrap 服务器必须共享总截止时间"
        );
    }

    #[test]
    fn default_config_uses_gateway_dns_defaults() {
        let config = AppConfig::default();

        assert_eq!(config.listen_host, "0.0.0.0");
        assert_eq!(config.listen_port, 53);
        assert!(config.listen_ipv6);
        assert_eq!(config.listen_ipv6_host, "::");
        assert_eq!(config.rate_limit_per_second, 2_000);
        assert_eq!(config.filter_max_size_mb, 200);
        assert!(!config.allow_insecure_http);
        assert_eq!(
            config.upstream_dns,
            [
                "https://dns.alidns.com/dns-query",
                "https://doh.pub/dns-query",
                "223.5.5.5",
                "119.29.29.29"
            ]
            .join("\n")
        );
        assert_eq!(config.filters.len(), 5);
        assert_eq!(config.filters[0].name, "AdGuard DNS filter");
        assert_eq!(config.filters[0].url, DEFAULT_ADGUARD_DNS_FILTER_URL);
        assert_eq!(config.filters[1].name, "AdBlock DNS Filters");
        assert_eq!(config.filters[1].url, DEFAULT_ADBLOCK_DNS_FILTER_URL);
        assert_eq!(config.filters[2].name, "HaGeZi Threat Intelligence Feeds");
        assert_eq!(config.filters[2].url, DEFAULT_HAGEZI_TIF_URL);
        assert_eq!(config.filters[3].name, "HaGeZi NSFW");
        assert_eq!(config.filters[3].url, DEFAULT_HAGEZI_NSFW_URL);
        assert_eq!(config.filters[4].name, "HaGeZi Gambling");
        assert_eq!(config.filters[4].url, DEFAULT_HAGEZI_GAMBLING_URL);
        // 默认清单只用上游官方地址，不允许混进 jsDelivr / gh-proxy 之类的加速镜像。
        for filter in &config.filters {
            assert!(
                filter.url.starts_with("https://raw.githubusercontent.com/")
                    || filter.url.starts_with("https://adguardteam.github.io/"),
                "默认清单出现了非官方地址：{}",
                filter.url
            );
        }
    }

    #[test]
    fn validates_client_access_lists() {
        let mut config = AppConfig {
            allowed_clients: "127.0.0.1\n192.168.0.0/16\n::1/128".into(),
            blocked_clients: "192.168.1.2".into(),
            ..AppConfig::default()
        };

        config.validate().expect("client lists should validate");

        config.allowed_clients = "not-a-network".into();

        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_and_parses_client_filtering_policies() {
        let mut config = AppConfig {
            client_filtering_rules: concat!(
                "# 家长控制例外\n",
                "192.168.1.50 => bypass\n",
                "192.168.1.0/24 => filter\n",
                "fd00::/8 => bypass",
            )
            .into(),
            ..AppConfig::default()
        };
        config.validate().expect("客户端过滤策略应有效");
        let rules = config.client_filtering_rule_specs().unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].profile, "bypass");
        assert_eq!(rules[1].profile, "filter");

        config.client_filtering_rules = "192.168.1.1 => disabled".into();
        assert!(config.validate().is_err());
        config.client_filtering_rules = "not-a-network => bypass".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_named_client_groups_and_schedules() {
        let mut config = AppConfig {
            client_policy_groups: "study => filter, safe_search, block:youtube|tiktok".into(),
            client_filtering_rules: "192.168.1.50 => study @ mon-fri 20:00-07:00".into(),
            ..AppConfig::default()
        };
        config.validate().expect("命名策略组与周计划应有效");
        let rules = config.client_filtering_rule_specs().unwrap();
        assert_eq!(rules[0].profile, "study");
        assert!(rules[0].schedule.is_some());

        config.client_filtering_rules = "192.168.1.50 => missing".into();
        assert!(config.validate().is_err());
        config.client_filtering_rules = "192.168.1.50 => study @ weekday 20:00-07:00".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn requires_token_when_monitoring_api_is_exposed() {
        let mut config = AppConfig {
            monitoring_api_enabled: true,
            monitoring_api_listen_host: "0.0.0.0".into(),
            monitoring_api_token: "short".into(),
            ..AppConfig::default()
        };
        assert!(config.validate().is_err());
        config.monitoring_api_token = "long-enough-token".into();
        config.validate().expect("非回环监控接口使用强令牌时应有效");
    }

    #[test]
    fn validates_response_protection_and_prefetch_settings() {
        let mut config = AppConfig::default();
        config.validate().expect("new defaults should validate");

        config.dns_cache_prefetch_hit_threshold = 1;
        assert!(config.validate().is_err());
        config.dns_cache_prefetch_hit_threshold = 10;

        config.dns_cache_optimistic_max_stale_seconds = 59;
        assert!(config.validate().is_err());
        config.dns_cache_optimistic_max_stale_seconds =
            default_dns_cache_optimistic_max_stale_seconds();

        config.blocking_response_ttl = 7 * 24 * 3600 + 1;
        assert!(config.validate().is_err());
        config.blocking_response_ttl = 60;

        config.rebinding_allowed_domains = "home.arpa\n*.router.example".into();
        config.validate().expect("trusted domains should validate");
        config.rebinding_allowed_domains = "not a domain".into();
        assert!(config.validate().is_err());
    }

    #[test]
    fn migrates_old_mdns_default_port() {
        let mut config = AppConfig {
            schema_version: 0,
            listen_host: "127.0.0.1".into(),
            listen_port: 5353,
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert_eq!(config.listen_host, "0.0.0.0");
        assert_eq!(config.listen_port, 53);
    }

    #[test]
    fn migrates_schema_defaults() {
        let mut config = AppConfig {
            schema_version: 0,
            allowed_clients: String::new(),
            rate_limit_per_second: 0,
            refuse_any: false,
            fallback_dns: String::new(),
            bootstrap_dns: String::new(),
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert_eq!(config.schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert!(!config.allowed_clients.trim().is_empty());
        assert_eq!(
            config.rate_limit_per_second,
            default_rate_limit_per_second()
        );
        assert!(config.refuse_any);
        assert!(!config.fallback_dns.trim().is_empty());
        assert!(!config.bootstrap_dns.trim().is_empty());
        assert!(config.runtime_watchdog_enabled);
        assert_eq!(
            config.runtime_watchdog_interval_seconds,
            default_runtime_watchdog_interval_seconds()
        );
        assert_eq!(config.filter_max_size_mb, default_filter_max_size_mb());
        assert_eq!(
            config.dns_cache_optimistic_max_stale_seconds,
            default_dns_cache_optimistic_max_stale_seconds()
        );
    }

    #[test]
    fn future_primary_file_does_not_fall_back_to_an_older_backup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let future = format!(
            r#"{{"schema_version":{}, "upstream_mode":"future-only"}}"#,
            CURRENT_CONFIG_SCHEMA_VERSION + 1
        );
        fs::write(&path, &future).unwrap();
        fs::write(
            backup_path(&path),
            serde_json::to_vec(&AppConfig::default()).unwrap(),
        )
        .unwrap();
        assert!(load_config_path(&path).unwrap_err().contains("高于"));
        assert_eq!(fs::read_to_string(&path).unwrap(), future);
        fs::write(&path, "{").unwrap();
        load_config_path(&path).unwrap();
    }

    #[test]
    fn loopback_port_migration_stops_at_schema_ten() {
        for (version, port) in [(9, 53), (10, 5353), (CURRENT_CONFIG_SCHEMA_VERSION, 5353)] {
            let mut cfg = AppConfig {
                schema_version: version,
                listen_host: "127.0.0.1".into(),
                listen_port: 5353,
                ..Default::default()
            };
            migrate_config(&mut cfg, None).unwrap();
            assert_eq!(cfg.listen_port, port);
            cfg.validate().unwrap();
        }
    }

    #[test]
    fn subscription_ids_are_canonical_case_unique_and_windows_safe() {
        let mut cfg = AppConfig::default();
        cfg.filters.truncate(1);
        cfg.filters[0].id = "  Mixed_01 ".into();
        assert!(cfg.validate().is_err());
        migrate_config(&mut cfg, None).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.filters[0].id, "Mixed_01");
        for id in ["con", "PrN", "aux", "NUL", "COM1", "com9", "lPt1", "LPT9"] {
            cfg.filters[0].id = id.into();
            assert!(cfg.validate().unwrap_err().contains("保留"));
        }
        for id in ["COM0", "lpt10", "console", "aux-data"] {
            cfg.filters[0].id = id.into();
            cfg.validate().unwrap();
        }
        let mut other = cfg.filters[0].clone();
        other.id = " AUX-data ".into();
        cfg.filters.push(other);
        migrate_config(&mut cfg, None).unwrap();
        assert!(cfg.validate().unwrap_err().contains("重复"));
    }

    #[test]
    fn migrates_coupled_query_log_settings_to_statistics() {
        let mut config = AppConfig {
            schema_version: 10,
            query_log_enabled: false,
            query_log_retention_hours: 168,
            query_log_ignored_domains: "heartbeat.example".into(),
            statistics_enabled: true,
            statistics_retention_hours: 720,
            statistics_ignored_domains: String::new(),
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert!(!config.statistics_enabled);
        assert_eq!(config.statistics_retention_hours, 168);
        assert_eq!(
            config.statistics_ignored_domains,
            config.query_log_ignored_domains
        );
    }

    #[test]
    fn current_config_preserves_statistics_retention() {
        let mut config = AppConfig {
            statistics_retention_hours: 365 * 24,
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert_eq!(config.statistics_retention_hours, 365 * 24);
    }

    #[test]
    fn permanent_statistics_retention_is_valid() {
        let config = AppConfig {
            statistics_retention_hours: 0,
            ..AppConfig::default()
        };

        config
            .validate()
            .expect("permanent retention should validate");
    }

    #[test]
    fn migrates_old_default_rate_limit_but_preserves_custom_value() {
        let mut legacy_default = AppConfig {
            schema_version: 7,
            rate_limit_per_second: LEGACY_DEFAULT_RATE_LIMIT_PER_SECOND,
            ..AppConfig::default()
        };
        migrate_config(&mut legacy_default, None).unwrap();
        assert_eq!(
            legacy_default.rate_limit_per_second,
            default_rate_limit_per_second()
        );

        let mut custom = AppConfig {
            schema_version: 7,
            rate_limit_per_second: 500,
            ..AppConfig::default()
        };
        migrate_config(&mut custom, None).unwrap();
        assert_eq!(custom.rate_limit_per_second, 500);
    }

    /// 升级不得替用户改配置：默认清单和默认上限都只作用于全新安装。
    #[test]
    fn upgrade_never_rewrites_existing_filter_settings() {
        let old_adguard_url = "https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/main/assets/filter_1.txt";
        let mut config = AppConfig {
            schema_version: 17,
            filters: vec![
                FilterSubscription {
                    id: "adguard-dns-filter".into(),
                    url: old_adguard_url.into(),
                    ..FilterSubscription::default()
                },
                FilterSubscription {
                    id: "custom".into(),
                    url: "https://example.com/custom.txt".into(),
                    ..FilterSubscription::default()
                },
            ],
            filter_max_size_mb: 50,
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert_eq!(config.schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
        assert_eq!(config.filters[0].url, old_adguard_url);
        assert_eq!(config.filters[1].url, "https://example.com/custom.txt");
        // 默认值的调整同样只作用于全新安装，不回头改写已有配置。
        assert_eq!(config.filter_max_size_mb, 50);
    }

    #[test]
    fn keeps_manually_lowered_filter_size_limit() {
        let mut config = AppConfig {
            schema_version: 17,
            filter_max_size_mb: 16,
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert_eq!(config.filter_max_size_mb, 16);
    }

    #[test]
    fn builds_ipv4_and_ipv6_listen_addresses() {
        let config = AppConfig::default();

        assert_eq!(
            config
                .listen_socket_addrs()
                .expect("listen addresses should validate"),
            ["0.0.0.0:53".parse().unwrap(), "[::]:53".parse().unwrap()]
        );
    }

    #[test]
    fn uses_configured_ipv6_listen_address() {
        let config = AppConfig {
            listen_ipv6_host: "::1".into(),
            ..AppConfig::default()
        };

        assert_eq!(
            config
                .listen_socket_addrs()
                .expect("listen addresses should validate"),
            ["0.0.0.0:53".parse().unwrap(), "[::1]:53".parse().unwrap()]
        );
    }

    #[test]
    fn validates_ipv6_listen_address_only_when_enabled() {
        let mut config = AppConfig {
            listen_ipv6_host: "127.0.0.1".into(),
            ..AppConfig::default()
        };
        assert!(config.validate().unwrap_err().contains("IPv6 监听地址"));

        config.listen_ipv6 = false;
        assert!(config.validate().is_ok());
        assert_eq!(
            config
                .listen_socket_addrs()
                .expect("disabled IPv6 should only bind IPv4"),
            ["0.0.0.0:53".parse().unwrap()]
        );
    }

    #[test]
    fn migrates_existing_dual_listener_to_all_ipv6_addresses() {
        let mut config = AppConfig {
            schema_version: 17,
            listen_ipv6_host: "::1".into(),
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert_eq!(config.listen_ipv6_host, "::");
        assert_eq!(config.schema_version, CURRENT_CONFIG_SCHEMA_VERSION);
    }

    #[test]
    fn preserves_legacy_ipv6_only_listener() {
        let mut config = AppConfig {
            schema_version: 6,
            listen_host: "::1".into(),
            ..AppConfig::default()
        };

        migrate_config(&mut config, None).unwrap();

        assert!(!config.listen_ipv6);
        assert_eq!(
            config
                .listen_socket_addrs()
                .expect("legacy listener should validate"),
            ["[::1]:53".parse().unwrap()]
        );
    }

    #[test]
    fn migrates_legacy_default_fallback_dns() {
        let mut config = AppConfig {
            schema_version: 5,
            fallback_dns: "1.1.1.1\n8.8.8.8".into(),
            ..AppConfig::default()
        };
        migrate_config(&mut config, None).unwrap();
        assert_eq!(config.fallback_dns, default_fallback_dns());

        // 用户自定义的 fallback 不应被迁移覆盖
        let mut custom = AppConfig {
            schema_version: 5,
            fallback_dns: "9.9.9.9".into(),
            ..AppConfig::default()
        };
        migrate_config(&mut custom, None).unwrap();
        assert_eq!(custom.fallback_dns, "9.9.9.9");
    }

    #[test]
    fn rejects_http_endpoints_by_default() {
        let mut config = AppConfig {
            upstream_dns: "http://dns.example.test/dns-query".into(),
            ..AppConfig::default()
        };
        assert!(config.validate().is_err());

        config.allow_insecure_http = true;
        config
            .validate()
            .expect("explicit HTTP opt-in should validate");
    }

    #[test]
    fn rejects_malformed_doh_url_during_validation() {
        let config = AppConfig {
            upstream_dns: "https://".into(),
            ..AppConfig::default()
        };

        assert!(config.validate().is_err());
    }

    #[test]
    fn migrates_legacy_http_configs_to_explicit_opt_in() {
        let mut config = AppConfig {
            schema_version: 4,
            upstream_dns: "http://dns.example.test/dns-query".into(),
            ..AppConfig::default()
        };
        config.allow_insecure_http = false;

        migrate_config(&mut config, None).unwrap();

        assert!(config.allow_insecure_http);
        config
            .validate()
            .expect("legacy HTTP config should remain valid");
    }
}
