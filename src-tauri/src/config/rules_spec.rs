use super::*;

pub(super) fn parse_upstream_servers(
    value: &str,
    allow_insecure_http: bool,
) -> Result<Vec<UpstreamServer>, String> {
    let servers = value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('!'))
        .map(|line| parse_upstream_server(line, allow_insecure_http))
        .collect::<Result<Vec<_>, _>>()?;

    if servers.is_empty() {
        return Err("上游 DNS 不能为空".into());
    }

    Ok(servers)
}

pub(super) fn parse_optional_upstream_servers(
    value: &str,
    allow_insecure_http: bool,
) -> Result<Vec<UpstreamServer>, String> {
    value
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with('!'))
        .map(|line| parse_upstream_server(line, allow_insecure_http))
        .collect::<Result<Vec<_>, _>>()
}

pub(super) fn parse_upstream_server(
    value: &str,
    allow_insecure_http: bool,
) -> Result<UpstreamServer, String> {
    if value.starts_with("tls://") {
        return parse_encrypted_upstream(value, "tls", |hostname, port| UpstreamServer::Tls {
            hostname,
            port,
        });
    }
    if value.starts_with("quic://") {
        return parse_encrypted_upstream(value, "quic", |hostname, port| UpstreamServer::Quic {
            hostname,
            port,
        });
    }
    if value.starts_with("https://") {
        return parse_doh_upstream(value);
    }
    if value.starts_with("http://") {
        if allow_insecure_http {
            return parse_doh_upstream(value);
        }
        return Err(
            "HTTP DoH 上游不安全。默认只允许 HTTPS DoH；如确需使用，请在安全防护中启用“允许不安全 HTTP”。"
                .into(),
        );
    }

    parse_dns_upstream(value)
}

fn parse_encrypted_upstream(
    value: &str,
    expected_scheme: &str,
    build: impl FnOnce(String, u16) -> UpstreamServer,
) -> Result<UpstreamServer, String> {
    let url = reqwest::Url::parse(value).map_err(|error| format!("加密 DNS 地址无效：{error}"))?;
    if url.scheme() != expected_scheme
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || !matches!(url.path(), "" | "/")
    {
        return Err(format!(
            "{} 上游格式必须是 {expected_scheme}://主机名[:端口]",
            expected_scheme.to_uppercase()
        ));
    }
    let hostname = url
        .host_str()
        .and_then(normalize_hostname)
        .ok_or_else(|| "加密 DNS 上游必须包含有效主机名".to_string())?;
    if hostname.parse::<IpAddr>().is_ok() {
        return Err("加密 DNS 上游必须使用证书对应的主机名，不能直接填写 IP".into());
    }
    Ok(build(hostname, url.port().unwrap_or(853)))
}

pub(super) fn parse_domain_upstream_rules(
    value: &str,
    allow_insecure_http: bool,
) -> Result<Vec<DomainUpstreamRuleSpec>, String> {
    value
        .lines()
        .enumerate()
        .filter_map(|(index, line)| parse_route_line(index, line))
        .map(|result| {
            let (index, pattern, upstreams) = result?;
            let (pattern, include_subdomains) = if let Some(pattern) = pattern.strip_prefix("*.") {
                (pattern, true)
            } else {
                (pattern, false)
            };
            let pattern = normalize_hostname(pattern)
                .ok_or_else(|| format!("域名分流第 {} 行的域名模式无效：{pattern}", index + 1))?;
            Ok(DomainUpstreamRuleSpec {
                pattern,
                include_subdomains,
                upstreams: parse_route_upstreams(index, upstreams, allow_insecure_http)?,
            })
        })
        .collect()
}

pub(super) fn parse_client_upstream_rules(
    value: &str,
    allow_insecure_http: bool,
) -> Result<Vec<ClientUpstreamRuleSpec>, String> {
    value
        .lines()
        .enumerate()
        .filter_map(|(index, line)| parse_route_line(index, line))
        .map(|result| {
            let (index, network, upstreams) = result?;
            validate_ip_or_cidr(network).map_err(|_| {
                format!(
                    "客户端上游策略第 {} 行必须是 IP 或 CIDR：{network}",
                    index + 1
                )
            })?;
            Ok(ClientUpstreamRuleSpec {
                network: network.to_string(),
                upstreams: parse_route_upstreams(index, upstreams, allow_insecure_http)?,
            })
        })
        .collect()
}

pub(super) fn parse_client_filtering_rules(
    value: &str,
) -> Result<Vec<ClientFilteringRuleSpec>, String> {
    value
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                return None;
            }
            Some((index, trimmed))
        })
        .map(|(index, line)| {
            let (network, policy_and_schedule) = line.split_once("=>").ok_or_else(|| {
                format!(
                    "客户端过滤策略第 {} 行格式必须是“IP/CIDR => 策略组 [@ 周期 时间]”",
                    index + 1
                )
            })?;
            let network = network.trim();
            validate_ip_or_cidr(network).map_err(|_| {
                format!(
                    "客户端过滤策略第 {} 行必须以有效 IP 或 CIDR 开头：{network}",
                    index + 1
                )
            })?;
            let (profile, schedule) = match policy_and_schedule.split_once('@') {
                Some((profile, schedule)) => (
                    profile.trim(),
                    Some(parse_client_schedule(index, schedule.trim())?),
                ),
                None => (policy_and_schedule.trim(), None),
            };
            let profile = profile.to_ascii_lowercase();
            if !valid_policy_name(&profile) {
                return Err(format!("客户端过滤策略第 {} 行的策略组名称无效", index + 1));
            }
            Ok(ClientFilteringRuleSpec {
                network: network.to_string(),
                profile,
                schedule,
            })
        })
        .collect()
}

pub(super) fn parse_client_policy_groups(
    value: &str,
) -> Result<Vec<ClientPolicyGroupSpec>, String> {
    let mut names = HashSet::new();
    let groups = value
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
                return None;
            }
            Some((index, trimmed))
        })
        .map(|(index, line)| {
            let (name, options) = line.split_once("=>").ok_or_else(|| {
                format!(
                    "客户端策略组第 {} 行格式必须是“名称 => filter|bypass, 选项”",
                    index + 1
                )
            })?;
            let name = name.trim().to_ascii_lowercase();
            if !valid_policy_name(&name) || matches!(name.as_str(), "filter" | "bypass" | "family")
            {
                return Err(format!(
                    "客户端策略组第 {} 行名称无效或使用了保留名称",
                    index + 1
                ));
            }
            if !names.insert(name.clone()) {
                return Err(format!("客户端策略组名称重复：{name}"));
            }

            let mut bypass = false;
            let mut mode_seen = false;
            let mut safe_search = false;
            let mut blocked_services = Vec::new();
            for option in options
                .split(',')
                .map(str::trim)
                .filter(|value| !value.is_empty())
            {
                let normalized = option.to_ascii_lowercase();
                match normalized.as_str() {
                    "filter" => {
                        if mode_seen {
                            return Err(format!("客户端策略组第 {} 行重复指定过滤模式", index + 1));
                        }
                        mode_seen = true;
                    }
                    "bypass" => {
                        if mode_seen {
                            return Err(format!("客户端策略组第 {} 行重复指定过滤模式", index + 1));
                        }
                        mode_seen = true;
                        bypass = true;
                    }
                    "safe_search" => safe_search = true,
                    _ => {
                        let Some(services) = normalized.strip_prefix("block:") else {
                            return Err(format!(
                                "客户端策略组第 {} 行包含未知选项：{option}",
                                index + 1
                            ));
                        };
                        blocked_services.extend(parse_blocked_services(
                            &services.replace('|', ","),
                            &format!("客户端策略组第 {} 行", index + 1),
                        )?);
                    }
                }
            }
            blocked_services.sort();
            blocked_services.dedup();
            Ok(ClientPolicyGroupSpec {
                name,
                bypass,
                safe_search,
                blocked_services,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    if groups.len() > 64 {
        return Err("客户端策略组不能超过 64 个".into());
    }
    Ok(groups)
}

pub(super) fn validate_client_policy_profiles(
    rules: &[ClientFilteringRuleSpec],
    groups: &[ClientPolicyGroupSpec],
) -> Result<(), String> {
    let names = groups
        .iter()
        .map(|group| group.name.as_str())
        .collect::<HashSet<_>>();
    for rule in rules {
        if !matches!(rule.profile.as_str(), "filter" | "bypass" | "family")
            && !names.contains(rule.profile.as_str())
        {
            return Err(format!(
                "客户端过滤策略引用了未定义的策略组：{}",
                rule.profile
            ));
        }
    }
    if rules.len() > 4096 {
        return Err("客户端过滤策略不能超过 4096 条".into());
    }
    Ok(())
}

fn valid_policy_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

fn parse_client_schedule(index: usize, value: &str) -> Result<ClientScheduleSpec, String> {
    let mut parts = value.split_whitespace();
    let days = parts
        .next()
        .ok_or_else(|| format!("客户端过滤策略第 {} 行缺少计划周期", index + 1))?;
    let time = parts
        .next()
        .ok_or_else(|| format!("客户端过滤策略第 {} 行缺少计划时间", index + 1))?;
    if parts.next().is_some() {
        return Err(format!(
            "客户端过滤策略第 {} 行计划格式必须是“mon-fri 20:00-07:00”",
            index + 1
        ));
    }
    let weekdays = parse_schedule_weekdays(days)
        .map_err(|error| format!("客户端过滤策略第 {} 行计划周期无效：{error}", index + 1))?;
    let (start, end) = time
        .split_once('-')
        .ok_or_else(|| format!("客户端过滤策略第 {} 行计划时间缺少连字符", index + 1))?;
    Ok(ClientScheduleSpec {
        weekdays,
        start_minute: parse_schedule_time(start)
            .map_err(|error| format!("客户端过滤策略第 {} 行开始时间无效：{error}", index + 1))?,
        end_minute: parse_schedule_time(end)
            .map_err(|error| format!("客户端过滤策略第 {} 行结束时间无效：{error}", index + 1))?,
    })
}

fn parse_schedule_weekdays(value: &str) -> Result<[bool; 7], String> {
    if value.eq_ignore_ascii_case("daily") {
        return Ok([true; 7]);
    }
    let mut weekdays = [false; 7];
    for part in value.to_ascii_lowercase().split(',') {
        let (start, end) = part.split_once('-').unwrap_or((part, part));
        let start = weekday_index(start).ok_or_else(|| format!("未知星期：{start}"))?;
        let end = weekday_index(end).ok_or_else(|| format!("未知星期：{end}"))?;
        let mut current = start;
        loop {
            weekdays[current] = true;
            if current == end {
                break;
            }
            current = (current + 1) % 7;
        }
    }
    if weekdays.iter().all(|selected| !selected) {
        return Err("至少选择一天".into());
    }
    Ok(weekdays)
}

fn weekday_index(value: &str) -> Option<usize> {
    match value.trim() {
        "mon" => Some(0),
        "tue" => Some(1),
        "wed" => Some(2),
        "thu" => Some(3),
        "fri" => Some(4),
        "sat" => Some(5),
        "sun" => Some(6),
        _ => None,
    }
}

fn parse_schedule_time(value: &str) -> Result<u16, String> {
    let (hour, minute) = value
        .trim()
        .split_once(':')
        .ok_or_else(|| "时间必须是 HH:MM".to_string())?;
    let hour = hour
        .parse::<u16>()
        .map_err(|_| "小时不是数字".to_string())?;
    let minute = minute
        .parse::<u16>()
        .map_err(|_| "分钟不是数字".to_string())?;
    if hour > 23 || minute > 59 {
        return Err("时间超出 00:00-23:59".into());
    }
    Ok(hour * 60 + minute)
}

pub(super) fn parse_blocked_services(value: &str, label: &str) -> Result<Vec<String>, String> {
    let mut services = Vec::new();
    for service in value
        .split(|character: char| character == ',' || character.is_whitespace())
        .map(str::trim)
        .filter(|service| !service.is_empty())
    {
        let service = service.to_ascii_lowercase();
        if !BLOCKED_SERVICE_KEYS.contains(&service.as_str()) {
            return Err(format!("{label}包含不支持的服务：{service}"));
        }
        services.push(service);
    }
    services.sort();
    services.dedup();
    Ok(services)
}

fn parse_route_line(index: usize, line: &str) -> Option<Result<(usize, &str, &str), String>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('!') {
        return None;
    }
    Some(
        trimmed
            .split_once("=>")
            .map(|(selector, upstreams)| (index, selector.trim(), upstreams.trim()))
            .filter(|(_, selector, upstreams)| !selector.is_empty() && !upstreams.is_empty())
            .ok_or_else(|| format!("上游分流第 {} 行格式必须是“匹配项 => 上游”", index + 1)),
    )
}

fn parse_route_upstreams(
    index: usize,
    value: &str,
    allow_insecure_http: bool,
) -> Result<Vec<UpstreamServer>, String> {
    let upstreams = value
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|value| parse_upstream_server(value, allow_insecure_http))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("上游分流第 {} 行无效：{error}", index + 1))?;
    if upstreams.is_empty() {
        return Err(format!("上游分流第 {} 行至少需要一个上游", index + 1));
    }
    Ok(upstreams)
}

fn parse_doh_upstream(value: &str) -> Result<UpstreamServer, String> {
    let url = reqwest::Url::parse(value).map_err(|e| format!("DoH 地址无效：{e}"))?;
    if url.host_str().is_none() || url.port_or_known_default().is_none() {
        return Err("DoH 地址必须包含有效主机名和端口".into());
    }
    Ok(UpstreamServer::Doh(value.to_string()))
}

fn parse_dns_upstream(value: &str) -> Result<UpstreamServer, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("上游 DNS 不能为空".into());
    }

    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return Ok(UpstreamServer::Udp(addr));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(UpstreamServer::Udp(SocketAddr::new(ip, 53)));
    }

    if let Some((host, port)) = split_host_port(trimmed)
        && let Some(host) = normalize_hostname(host)
    {
        return Ok(UpstreamServer::UdpHostname {
            hostname: host,
            port,
        });
    }

    Err("上游 DNS 必须是 IP、IP:端口、域名:端口、DoH、DoT 或 DoQ 地址".to_string())
}

fn split_host_port(value: &str) -> Option<(&str, u16)> {
    if let Some((host, port)) = value.rsplit_once(':')
        && let Ok(port) = port.parse::<u16>()
    {
        return Some((host.trim_matches(['[', ']']), port));
    }

    normalize_hostname(value).map(|_| (value, 53))
}

pub(crate) fn normalize_hostname(value: &str) -> Option<String> {
    let hostname = value.trim().trim_end_matches('.').to_ascii_lowercase();
    if hostname.is_empty() || hostname.len() > 253 {
        return None;
    }
    if hostname.split('.').any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return None;
    }
    if !hostname
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.'))
    {
        return None;
    }
    Some(hostname)
}

pub(crate) fn resolve_hostname_socket_addrs(
    host: &str,
    port: u16,
    bootstrap_servers: &[SocketAddr],
) -> Result<Vec<SocketAddr>, String> {
    for &server in bootstrap_servers {
        match resolve_hostname_with_bootstrap(host, port, server) {
            Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
            Err(_) => continue,
            Ok(_) => continue,
        }
    }

    let mut seen = HashSet::new();
    let addrs = (host, port)
        .to_socket_addrs()
        .map_err(|_| "无法通过 bootstrap 或系统解析上游 DNS 地址".to_string())?
        .filter(|addr| seen.insert(*addr))
        .take(MAX_RESOLVED_UPSTREAM_ADDRESSES)
        .collect::<Vec<_>>();
    if addrs.is_empty() {
        return Err("无法解析上游 DNS 地址".to_string());
    }
    Ok(addrs)
}

pub(crate) fn resolve_hostname_socket_addrs_until(
    host: &str,
    port: u16,
    bootstrap_servers: &[SocketAddr],
    deadline: Instant,
) -> Result<Vec<SocketAddr>, String> {
    if bootstrap_servers.is_empty() {
        return Err("运行期间重新解析域名上游需要配置 bootstrap DNS".to_string());
    }

    for &server in bootstrap_servers {
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .map(|remaining| remaining.min(BOOTSTRAP_TIMEOUT))
            .ok_or_else(|| "解析上游 DNS 地址超过总超时".to_string())?;
        match resolve_hostname_with_bootstrap_timeout(host, port, server, timeout) {
            Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
            Err(_) => continue,
            Ok(_) => continue,
        }
    }

    Err("无法在总超时内通过 bootstrap 解析上游 DNS 地址".to_string())
}

pub(super) fn parse_bootstrap_servers(value: &str) -> Result<Vec<SocketAddr>, String> {
    let mut servers = Vec::new();
    for (index, line) in value.lines().enumerate() {
        let item = line.split_whitespace().next().unwrap_or_default().trim();
        if item.is_empty() || item.starts_with('#') || item.starts_with('!') {
            continue;
        }

        if let Ok(addr) = item.parse::<SocketAddr>() {
            servers.push(addr);
            continue;
        }
        if let Ok(ip) = item.parse::<IpAddr>() {
            servers.push(SocketAddr::new(ip, 53));
            continue;
        }

        return Err(format!(
            "Bootstrap DNS 第 {} 行必须是 IP 或 IP:端口：{item}",
            index + 1
        ));
    }
    Ok(servers)
}

pub(super) fn resolve_hostname_with_bootstrap(
    host: &str,
    port: u16,
    server: SocketAddr,
) -> Result<Vec<SocketAddr>, String> {
    resolve_hostname_with_bootstrap_timeout(host, port, server, BOOTSTRAP_TIMEOUT)
}

fn resolve_hostname_with_bootstrap_timeout(
    host: &str,
    port: u16,
    server: SocketAddr,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let (ipv4, ipv6) = thread::scope(|scope| {
        let ipv4 = scope.spawn(|| query_bootstrap_records(host, server, 1, timeout));
        let ipv6 = scope.spawn(|| query_bootstrap_records(host, server, 28, timeout));
        (
            ipv4.join()
                .unwrap_or_else(|_| Err("bootstrap A 查询线程异常".into())),
            ipv6.join()
                .unwrap_or_else(|_| Err("bootstrap AAAA 查询线程异常".into())),
        )
    });

    let mut seen = HashSet::new();
    let mut addrs = Vec::new();
    let ordered = if server.is_ipv6() {
        [ipv6, ipv4]
    } else {
        [ipv4, ipv6]
    };
    for result in ordered.into_iter().flatten() {
        for ip in result {
            let addr = SocketAddr::new(ip, port);
            if seen.insert(addr) {
                addrs.push(addr);
            }
        }
    }
    if addrs.is_empty() {
        return Err("bootstrap DNS 没有返回可用 IP".into());
    }
    addrs.truncate(MAX_RESOLVED_UPSTREAM_ADDRESSES);
    Ok(addrs)
}

fn query_bootstrap_records(
    host: &str,
    server: SocketAddr,
    qtype: u16,
    timeout: Duration,
) -> Result<Vec<IpAddr>, String> {
    let query = build_dns_query(host, qtype)?;
    let bind_addr = if server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind_addr).map_err(|e| format!("创建 bootstrap 查询失败：{e}"))?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("设置 bootstrap 查询超时失败：{e}"))?;
    socket
        .connect(server)
        .map_err(|e| format!("连接 bootstrap DNS 失败：{e}"))?;
    socket
        .send(&query)
        .map_err(|e| format!("请求 bootstrap DNS 失败：{e}"))?;

    let mut response = [0_u8; 4096];
    let len = socket
        .recv(&mut response)
        .map_err(|e| format!("读取 bootstrap DNS 响应失败：{e}"))?;
    parse_bootstrap_ip_response(&response[..len], &query, qtype)
}

pub(super) fn build_dns_query(host: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let query_id = BOOTSTRAP_QUERY_ID.fetch_add(1, Ordering::Relaxed);
    let [id_high, id_low] = query_id.to_be_bytes();
    let mut packet = vec![id_high, id_low, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    for label in host.trim_end_matches('.').split('.') {
        let label_len =
            u8::try_from(label.len()).map_err(|_| "DNS label 长度超过 63 字节".to_string())?;
        if label_len == 0 || label_len > 63 {
            return Err("DNS 域名格式无效".into());
        }
        packet.push(label_len);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    Ok(packet)
}

pub(super) fn parse_bootstrap_ip_response(
    response: &[u8],
    query: &[u8],
    qtype: u16,
) -> Result<Vec<IpAddr>, String> {
    if response.len() < 12 || query.len() < 2 || response[0..2] != query[0..2] {
        return Err("bootstrap DNS 响应无效".into());
    }
    if response[3] & 0x0f != 0 {
        return Err("bootstrap DNS 未返回可用记录".into());
    }

    let question_count = read_u16(response, 4).ok_or("bootstrap DNS 响应缺少 question")?;
    let answer_count = read_u16(response, 6).ok_or("bootstrap DNS 响应缺少 answer")?;
    let mut offset = 12;
    for _ in 0..question_count {
        offset = skip_dns_name(response, offset).ok_or("bootstrap DNS question 格式无效")?;
        offset = offset.saturating_add(4);
        if offset > response.len() {
            return Err("bootstrap DNS question 越界".into());
        }
    }

    let mut ips = Vec::new();
    for _ in 0..answer_count {
        let header_offset =
            skip_dns_name(response, offset).ok_or("bootstrap DNS answer 格式无效")?;
        if header_offset + 10 > response.len() {
            return Err("bootstrap DNS answer 越界".into());
        }

        let record_type = read_u16(response, header_offset).unwrap_or_default();
        let record_class = read_u16(response, header_offset + 2).unwrap_or_default();
        let data_len = read_u16(response, header_offset + 8).unwrap_or_default() as usize;
        let data_offset = header_offset + 10;
        let data_end = data_offset.saturating_add(data_len);
        if data_end > response.len() {
            return Err("bootstrap DNS answer 数据越界".into());
        }

        if record_class == 1 && record_type == qtype {
            if qtype == 1 && data_len == 4 {
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    response[data_offset],
                    response[data_offset + 1],
                    response[data_offset + 2],
                    response[data_offset + 3],
                )));
            }
            if qtype == 28 && data_len == 16 {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&response[data_offset..data_end]);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
        }

        offset = data_end;
    }

    if ips.is_empty() {
        return Err("bootstrap DNS 没有返回可用 IP".into());
    }
    Ok(ips)
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    loop {
        let length = *packet.get(offset)? as usize;
        offset += 1;
        if length == 0 {
            return Some(offset);
        }
        if length & 0b1100_0000 == 0b1100_0000 {
            packet.get(offset)?;
            return Some(offset + 1);
        }
        if length & 0b1100_0000 != 0 {
            return None;
        }
        offset = offset.checked_add(length)?;
        if offset > packet.len() {
            return None;
        }
    }
}

pub(super) fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let first = *bytes.get(offset)?;
    let second = *bytes.get(offset + 1)?;
    Some(u16::from_be_bytes([first, second]))
}
