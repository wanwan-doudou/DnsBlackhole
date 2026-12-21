use super::*;

impl AppConfig {
    pub(crate) fn validate_schema_version(&self) -> Result<(), String> {
        supported_version(u64::from(self.schema_version)).map_err(|e| e.to_string())
    }

    pub fn validate(&self) -> Result<(), String> {
        self.validate_schema_version()?;
        self.listen_socket_addrs()?;
        let upstreams = self.upstream_servers()?;
        let fallbacks = self.fallback_servers()?;
        let domain_rules = self.domain_upstream_rule_specs()?;
        let client_rules = self.client_upstream_rule_specs()?;
        let client_filtering_rules = self.client_filtering_rule_specs()?;
        let client_policy_groups = self.client_policy_group_specs()?;
        validate_client_policy_profiles(&client_filtering_rules, &client_policy_groups)?;
        parse_blocked_services(&self.family_blocked_services, "家庭策略")?;
        if self.dnssec_enabled
            && upstreams
                .iter()
                .chain(fallbacks.iter())
                .chain(domain_rules.iter().flat_map(|rule| rule.upstreams.iter()))
                .chain(client_rules.iter().flat_map(|rule| rule.upstreams.iter()))
                .any(is_insecure_doh)
        {
            return Err("启用 DNSSEC 后不能使用不安全的 HTTP DoH 上游".into());
        }
        parse_bootstrap_servers(&self.bootstrap_dns)?;
        if !(10..=3600).contains(&self.runtime_watchdog_interval_seconds) {
            return Err("自恢复检查间隔必须在 10 到 3600 秒之间".into());
        }
        self.monitoring_api_socket_addr()?;
        if !(5..=720).contains(&self.web_admin_session_idle_minutes) {
            return Err("Web 管理会话空闲超时必须在 5 到 720 分钟之间".into());
        }
        if !matches!(self.filter_update_interval_hours, 6 | 12 | 24 | 72 | 168) {
            return Err("过滤器更新间隔只能是 6、12、24、72 或 168 小时".into());
        }
        if !(1..=MAX_FILTER_SIZE_MB).contains(&self.filter_max_size_mb) {
            return Err(format!(
                "单个过滤器最大下载大小必须在 1 到 {MAX_FILTER_SIZE_MB} MB 之间"
            ));
        }
        validate_filter_proxy(self)?;
        validate_client_list(&self.allowed_clients, "允许客户端")?;
        validate_client_list(&self.blocked_clients, "拒绝客户端")?;
        if self.rate_limit_per_second > 100_000 {
            return Err("每客户端限速不能超过每秒 100000 次查询".into());
        }
        if self.query_log_retention_hours == 0 || self.query_log_retention_hours > 24 * 365 {
            return Err("查询日志保留时间必须在 1 小时到 365 天之间".into());
        }
        if self.statistics_retention_hours > MAX_STATISTICS_RETENTION_HOURS {
            return Err("统计数据保留时间必须为永久或 1 小时到 365 天".into());
        }
        if self.security_event_retention_hours == 0
            || self.security_event_retention_hours > 24 * 365
        {
            return Err("安全事件保留时间必须在 1 小时到 365 天之间".into());
        }
        if self.dns_cache_enabled && self.dns_cache_size == 0 {
            return Err("DNS 缓存大小必须大于 0".into());
        }
        if self.dns_cache_size > 512 * 1024 * 1024 {
            return Err("DNS 缓存大小不能超过 512 MB".into());
        }
        if self.dns_cache_min_ttl > 7 * 24 * 3600 || self.dns_cache_max_ttl > 7 * 24 * 3600 {
            return Err("DNS 缓存 TTL 不能超过 7 天".into());
        }
        if self.dns_cache_max_ttl > 0 && self.dns_cache_min_ttl > self.dns_cache_max_ttl {
            return Err("DNS 缓存最小 TTL 不能大于最大 TTL".into());
        }
        if !(60..=7 * 24 * 3600).contains(&self.dns_cache_optimistic_max_stale_seconds) {
            return Err("乐观缓存最大陈旧时间必须在 60 秒到 7 天之间".into());
        }
        if !(2..=10_000).contains(&self.dns_cache_prefetch_hit_threshold) {
            return Err("热门域名预取命中阈值必须在 2 到 10000 之间".into());
        }
        if self.blocking_response_ttl > 7 * 24 * 3600 {
            return Err("拦截响应 TTL 不能超过 7 天".into());
        }
        validate_filters(&self.filters, self.allow_insecure_http)?;
        validate_blocking_config(self)?;
        validate_dns_rewrites(&self.dns_rewrites)?;
        validate_client_names(&self.client_names)?;
        validate_ignored_domains(&self.query_log_ignored_domains)?;
        validate_ignored_domains(&self.statistics_ignored_domains)?;
        validate_domain_list(&self.rebinding_allowed_domains, "Rebinding 可信域名")?;
        Ok(())
    }

    pub(crate) fn monitoring_api_socket_addr(&self) -> Result<SocketAddr, String> {
        let host = self.monitoring_api_listen_host.trim();
        let ip = host
            .parse::<IpAddr>()
            .map_err(|_| "监控接口监听地址必须是 IP 地址".to_string())?;
        if self.monitoring_api_port == 0 {
            return Err("监控接口端口必须大于 0".into());
        }
        if self.monitoring_api_enabled
            && !ip.is_loopback()
            && self.monitoring_api_token.trim().len() < 16
        {
            return Err("监控接口监听非本机地址时，访问令牌至少需要 16 个字符".into());
        }
        if self.monitoring_api_enabled && self.monitoring_api_port == self.listen_port {
            return Err("监控接口端口不能与 DNS 监听端口相同".into());
        }
        if self.monitoring_api_token.len() > 256 {
            return Err("监控接口访问令牌不能超过 256 个字符".into());
        }
        Ok(SocketAddr::new(ip, self.monitoring_api_port))
    }
}

fn is_insecure_doh(server: &UpstreamServer) -> bool {
    matches!(server, UpstreamServer::Doh(url) if url.starts_with("http://"))
}

fn validate_filter_proxy(config: &AppConfig) -> Result<(), String> {
    let proxy_url = match config.filter_proxy_mode {
        FilterProxyMode::Direct => return Ok(()),
        FilterProxyMode::System => config.filter_system_proxy_url.trim(),
        FilterProxyMode::Custom => config.filter_proxy_url.trim(),
    };
    if proxy_url.is_empty() {
        if config.filter_proxy_mode == FilterProxyMode::Custom {
            return Err("自定义过滤器下载代理不能为空".into());
        }
        return Ok(());
    }

    let parsed = reqwest::Url::parse(proxy_url)
        .map_err(|error| format!("过滤器下载代理地址无效：{error}"))?;
    if !matches!(parsed.scheme(), "http" | "https" | "socks5" | "socks5h")
        || parsed.host_str().is_none()
    {
        return Err("过滤器下载代理必须是有效的 HTTP、HTTPS 或 SOCKS5 地址".into());
    }
    Ok(())
}

fn validate_blocking_config(config: &AppConfig) -> Result<(), String> {
    if config.blocking_mode != BlockingMode::CustomIp {
        return Ok(());
    }

    let ipv4 = config.blocking_custom_ipv4.trim();
    let ipv6 = config.blocking_custom_ipv6.trim();
    if ipv4.is_empty() && ipv6.is_empty() {
        return Err("自定义拦截 IP 模式需要至少填写一个 IPv4 或 IPv6 地址".into());
    }
    if !ipv4.is_empty() && ipv4.parse::<Ipv4Addr>().is_err() {
        return Err(format!("自定义拦截 IPv4 地址无效：{ipv4}"));
    }
    if !ipv6.is_empty() && ipv6.parse::<Ipv6Addr>().is_err() {
        return Err(format!("自定义拦截 IPv6 地址无效：{ipv6}"));
    }
    Ok(())
}

pub(crate) fn dns_rewrite_line(line: &str) -> Option<&str> {
    let content = line.split('#').next().unwrap_or("").trim();
    (!content.is_empty() && !content.starts_with('!')).then_some(content)
}

fn validate_dns_rewrites(value: &str) -> Result<(), String> {
    for (index, line) in value.lines().enumerate() {
        let Some(trimmed) = dns_rewrite_line(line) else {
            continue;
        };

        let mut parts = trimmed.split_whitespace();
        let (Some(domain), Some(ip)) = (parts.next(), parts.next()) else {
            return Err(format!(
                "DNS 重写第 {} 行格式必须是“域名 IP”：{trimmed}",
                index + 1
            ));
        };
        let domain = domain.strip_prefix("*.").unwrap_or(domain);
        if normalize_hostname(domain).is_none() {
            return Err(format!("DNS 重写第 {} 行域名无效：{domain}", index + 1));
        }
        if ip.parse::<IpAddr>().is_err() {
            return Err(format!("DNS 重写第 {} 行 IP 地址无效：{ip}", index + 1));
        }
        if parts.next().is_some() {
            return Err(format!(
                "DNS 重写第 {} 行只能包含“域名 IP”两项：{trimmed}",
                index + 1
            ));
        }
    }
    Ok(())
}

fn validate_client_names(value: &str) -> Result<(), String> {
    for (index, line) in value.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }

        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let ip = parts.next().unwrap_or_default();
        let name = parts.next().map(str::trim).unwrap_or_default();
        if ip.parse::<IpAddr>().is_err() {
            return Err(format!(
                "客户端名称第 {} 行必须以 IP 地址开头：{ip}",
                index + 1
            ));
        }
        if name.is_empty() {
            return Err(format!(
                "客户端名称第 {} 行缺少名称，格式是“IP 名称”",
                index + 1
            ));
        }
    }
    Ok(())
}

fn validate_ignored_domains(value: &str) -> Result<(), String> {
    validate_domain_list(value, "日志忽略清单")
}

fn validate_domain_list(value: &str, label: &str) -> Result<(), String> {
    for (index, line) in value.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
            continue;
        }

        let domain = trimmed.strip_prefix("*.").unwrap_or(trimmed);
        if normalize_hostname(domain).is_none() {
            return Err(format!("{label}第 {} 行域名无效：{trimmed}", index + 1));
        }
    }
    Ok(())
}

fn validate_client_list(value: &str, label: &str) -> Result<(), String> {
    for (index, line) in value.lines().enumerate() {
        let item = line.split_whitespace().next().unwrap_or_default().trim();
        if item.is_empty() || item.starts_with('#') || item.starts_with('!') {
            continue;
        }

        if validate_ip_or_cidr(item).is_err() {
            return Err(format!(
                "{label}第 {} 行必须是 IP 地址或 CIDR 网段：{item}",
                index + 1
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_ip_or_cidr(value: &str) -> Result<(), ()> {
    if value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }

    let Some((ip, prefix_len)) = value.split_once('/') else {
        return Err(());
    };
    let ip = ip.parse::<IpAddr>().map_err(|_| ())?;
    let prefix_len = prefix_len.parse::<u8>().map_err(|_| ())?;
    match ip {
        IpAddr::V4(_) if prefix_len <= 32 => Ok(()),
        IpAddr::V6(_) if prefix_len <= 128 => Ok(()),
        _ => Err(()),
    }
}

fn validate_filters(
    filters: &[FilterSubscription],
    allow_insecure_http: bool,
) -> Result<(), String> {
    let mut ids = HashSet::new();
    for filter in filters {
        let id = filter.id.trim();
        if id.is_empty() {
            return Err("黑名单清单 ID 不能为空".into());
        }
        if !id
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        {
            return Err(format!("黑名单清单 ID 只能包含字母、数字、-、_：{id}"));
        }
        if id != filter.id {
            return Err(format!("黑名单清单 ID 首尾不能含空白：{id}"));
        }
        let folded = id.to_ascii_lowercase();
        if matches!(folded.as_str(), "con" | "prn" | "aux" | "nul")
            || matches!(
                folded.as_bytes(),
                [b'c', b'o', b'm', b'1'..=b'9'] | [b'l', b'p', b't', b'1'..=b'9']
            )
        {
            return Err(format!("黑名单清单 ID 不能使用设备保留名称：{id}"));
        }
        if !ids.insert(folded) {
            return Err(format!("黑名单清单 ID 重复：{id}"));
        }

        if filter.name.trim().is_empty() {
            return Err("黑名单清单名称不能为空".into());
        }

        let url = filter.url.trim();
        if url.is_empty() {
            return Err(format!("{} 的清单地址不能为空", filter.name));
        }
        if url.starts_with("https://") {
            continue;
        }
        if url.starts_with("http://") {
            if allow_insecure_http {
                continue;
            }
            return Err(format!(
                "{} 使用了不安全的 HTTP 清单地址。默认只允许 HTTPS；如确需使用，请在安全防护中启用“允许不安全 HTTP”。",
                filter.name
            ));
        }
        if !url.starts_with("https://") {
            return Err(format!("{} 的清单地址必须以 https:// 开头", filter.name));
        }
    }
    Ok(())
}
