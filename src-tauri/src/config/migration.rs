use super::*;

pub(crate) type ConfigFields = serde_json::Map<String, serde_json::Value>;

pub(crate) fn submitted_version(fields: &ConfigFields) -> Result<u64, String> {
    let version = match fields.get("schema_version") {
        Some(value) => value.as_u64().ok_or("配置版本必须是非负整数")?,
        None => 0,
    };
    supported_version(version).map_err(|e| e.to_string())?;
    Ok(version)
}

pub(crate) trait SubmittedConfig {
    fn prepare(self, previous: &AppConfig) -> Result<AppConfig, String>;
}

impl SubmittedConfig for AppConfig {
    fn prepare(mut self, previous: &AppConfig) -> Result<AppConfig, String> {
        migrate_config(&mut self, Some(previous))?;
        Ok(self)
    }
}

fn config_fields(config: &AppConfig) -> Result<ConfigFields, String> {
    match serde_json::to_value(config).map_err(|e| e.to_string())? {
        serde_json::Value::Object(fields) => Ok(fields),
        _ => Err("配置无法序列化为对象".into()),
    }
}

impl SubmittedConfig for ConfigFields {
    fn prepare(mut self, previous: &AppConfig) -> Result<AppConfig, String> {
        let version = submitted_version(&self)?;
        let mut inherited = ConfigFields::new();
        if version < u64::from(CURRENT_CONFIG_SCHEMA_VERSION) {
            self.insert("schema_version".into(), version.into());
            inherited = config_fields(previous)?;
            inherited.retain(|key, _| !self.contains_key(key));
            self.extend(inherited.clone());
        }
        let decode = |fields: ConfigFields| {
            serde_json::from_value::<AppConfig>(fields.into())
                .map_err(|e| format!("解析提交配置失败：{e}"))
        };
        let config = decode(self)?.prepare(previous)?;
        if inherited.is_empty() {
            return Ok(config);
        }
        // 继承字段已经是当前格式，历史默认值转换只应影响旧报文实际提交的字段。
        let mut migrated = config_fields(&config)?;
        migrated.append(&mut inherited);
        decode(migrated)
    }
}

pub(crate) fn migrate_config(
    config: &mut AppConfig,
    previous: Option<&AppConfig>,
) -> Result<(), String> {
    config.validate_schema_version()?;
    if let Some(previous) = previous {
        if config.schema_version < 11 {
            config.statistics_enabled = previous.statistics_enabled;
            config.statistics_retention_hours = previous.statistics_retention_hours;
            config
                .statistics_ignored_domains
                .clone_from(&previous.statistics_ignored_domains);
        }
        if config.schema_version < 16 {
            config
                .client_policy_groups
                .clone_from(&previous.client_policy_groups);
            config.family_safe_search = previous.family_safe_search;
            config
                .family_blocked_services
                .clone_from(&previous.family_blocked_services);
            config.monitoring_api_enabled = previous.monitoring_api_enabled;
            config
                .monitoring_api_listen_host
                .clone_from(&previous.monitoring_api_listen_host);
            config.monitoring_api_port = previous.monitoring_api_port;
            config
                .monitoring_api_token
                .clone_from(&previous.monitoring_api_token);
        }
        if config.schema_version < 17 {
            config.dns_cache_optimistic_max_stale_seconds =
                previous.dns_cache_optimistic_max_stale_seconds;
        }
        if config.schema_version < 18 {
            config
                .listen_ipv6_host
                .clone_from(&previous.listen_ipv6_host);
        }
        if config.schema_version < 19 {
            config.web_admin_session_idle_minutes = previous.web_admin_session_idle_minutes;
            config.web_admin_secure_cookie = previous.web_admin_secure_cookie;
        }
    }
    if previous.is_none() && config.schema_version < 18 {
        config.listen_ipv6_host = default_listen_ipv6_host();
    }
    if previous.is_none() && config.schema_version < 17 {
        config.dns_cache_optimistic_max_stale_seconds =
            default_dns_cache_optimistic_max_stale_seconds();
    }
    if previous.is_none() && config.schema_version < 11 {
        // 旧版本的日志开关与忽略域名同时控制持久化统计；迁移时保持原有行为，
        // 用户之后可以在设置中独立调整。
        config.statistics_enabled = config.query_log_enabled;
        config.statistics_retention_hours = config.query_log_retention_hours;
        config.statistics_ignored_domains = config.query_log_ignored_domains.clone();
    }
    if config.schema_version < 10
        && config.listen_host.trim() == "127.0.0.1"
        && config.listen_port == 5353
    {
        config.listen_port = default_listen_port();
    }
    if config.schema_version < 4
        && config.listen_host.trim() == "127.0.0.1"
        && config.listen_port == default_listen_port()
    {
        config.listen_host = default_listen_host();
    }
    // 旧版本允许在主监听地址中直接填写 IPv6，迁移时保留其单地址监听行为。
    if config.schema_version < 7 && config.listen_host.trim().parse::<Ipv6Addr>().is_ok() {
        config.listen_ipv6 = false;
    }
    if config.schema_version < 8
        && config.rate_limit_per_second == LEGACY_DEFAULT_RATE_LIMIT_PER_SECOND
    {
        // 路由器做 DNS 转发时，几十到上百台设备可能共用同一个来源 IP。
        config.rate_limit_per_second = default_rate_limit_per_second();
    }
    if config.schema_version < 1 {
        if config.allowed_clients.trim().is_empty() {
            config.allowed_clients = default_allowed_clients();
        }
        if config.rate_limit_per_second == 0 {
            config.rate_limit_per_second = default_rate_limit_per_second();
        }
        config.refuse_any = true;
    }
    if config.schema_version < 2 {
        if config.bootstrap_dns.trim().is_empty() {
            config.bootstrap_dns = default_bootstrap_dns();
        }
        if config.fallback_dns.trim().is_empty() {
            config.fallback_dns = default_fallback_dns();
        }
    }
    if config.schema_version < 3 && config.runtime_watchdog_interval_seconds == 0 {
        config.runtime_watchdog_interval_seconds = default_runtime_watchdog_interval_seconds();
    }
    if config.schema_version < 5
        && let Some(previous) = previous
    {
        config.allow_insecure_http = previous.allow_insecure_http;
        config.filter_max_size_mb = previous.filter_max_size_mb;
    } else if config.schema_version < 5 {
        if config.filter_max_size_mb == 0 {
            config.filter_max_size_mb = default_filter_max_size_mb();
        }
        if uses_insecure_http_endpoint(config) {
            config.allow_insecure_http = true;
        }
    }
    // 旧默认 fallback（1.1.1.1/8.8.8.8）在国内网络下基本不可用，仅当用户没改过时替换成新默认值
    if config.schema_version < 6 && is_legacy_default_fallback_dns(&config.fallback_dns) {
        config.fallback_dns = default_fallback_dns();
    }
    for filter in &mut config.filters {
        if filter.id.trim() != filter.id {
            filter.id = filter.id.trim().to_owned();
        }
    }
    config.schema_version = CURRENT_CONFIG_SCHEMA_VERSION;
    Ok(())
}

fn is_legacy_default_fallback_dns(fallback_dns: &str) -> bool {
    let lines = fallback_dns
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    lines == ["1.1.1.1", "8.8.8.8"]
}

fn uses_insecure_http_endpoint(config: &AppConfig) -> bool {
    config
        .upstream_dns
        .lines()
        .chain(config.fallback_dns.lines())
        .any(|line| line.trim().starts_with("http://"))
        || config
            .filters
            .iter()
            .any(|filter| filter.url.trim().starts_with("http://"))
}
