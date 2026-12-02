use super::{
    access::ClientAccess,
    cache::{DnsCacheStore, QueryCacheKey},
    client_policy::ClientFilteringMode,
    diagnostics::{
        UpstreamDiagnosticResult, build_query, parse_client_ip, parse_query_type, test_upstreams,
    },
    filter_runtime::FilterRuntime,
    local_reverse::is_local_reverse_name,
    protocol::*,
    rules::{BlockMatch, DnsRewriteAction},
    stats::{DnsStats, current_second},
    upstream::{RuntimeUpstream, UpstreamTraffic, format_upstream_server},
    upstream_routes::UpstreamRoutes,
    worker::{cache_scope, forward_query_with_fallback, response_protection_block},
};
use crate::config::AppConfig;
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::{Arc, Mutex, atomic::AtomicUsize},
    time::Instant,
};

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Mode {
    Preview,
    #[default]
    Resolve,
}
#[derive(Deserialize)]
pub(crate) struct TraceRequest {
    pub domain: String,
    #[serde(alias = "queryType")]
    pub query_type: String,
    #[serde(alias = "clientIp")]
    pub client_ip: Option<String>,
    #[serde(default)]
    pub mode: Mode,
    #[serde(default, alias = "probeAllUpstreams")]
    pub probe_all_upstreams: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
struct DiagnosticStep {
    stage: String,
    title: String,
    status: String,
    detail: String,
    duration_ms: Option<u64>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct EnhancedDnsDiagnosticReport {
    domain: String,
    normalized_domain: String,
    query_type: String,
    mode: Mode,
    client_ip: Option<String>,
    client_policy: String,
    client_policy_source: Option<String>,
    final_status: String,
    final_detail: String,
    matched_rule: Option<String>,
    rule_source: Option<String>,
    rule_type: Option<String>,
    allowlist_rule: Option<String>,
    important_overrode: bool,
    route_source: String,
    route_rule: Option<String>,
    selected_upstreams: Vec<String>,
    cache_status: String,
    cache_ttl_remaining: Option<u64>,
    steps: Vec<DiagnosticStep>,
    answers: Vec<DnsResponseAnswer>,
    response_code: Option<u8>,
    authenticated_data: bool,
    upstreams: Vec<UpstreamDiagnosticResult>,
}
const STAGES: [(&str, &str); 11] = [
    ("access_control", "客户端访问控制"),
    ("rewrites", "本地重写与 hosts"),
    ("client_policy", "客户端策略与时段"),
    ("protection_pause", "临时暂停"),
    ("family_policy", "家庭保护"),
    ("filter_rules", "过滤规则"),
    ("private_reverse", "私网反查"),
    ("upstream_route", "上游分流"),
    ("cache", "DNS 缓存"),
    ("upstream_forward", "上游查询"),
    ("response_protection", "响应保护"),
];
impl EnhancedDnsDiagnosticReport {
    fn mark(&mut self, stage: &str, status: &str, detail: impl Into<String>) {
        let step = self
            .steps
            .iter_mut()
            .find(|s| s.stage == stage)
            .expect("已注册的诊断阶段");
        step.status = status.into();
        step.detail = detail.into();
    }
    fn finish(&mut self, status: &str, detail: impl Into<String>) {
        self.final_status = status.into();
        self.final_detail = detail.into();
    }
    fn answer(&mut self, response: &[u8]) {
        if let Some(summary) = summarize_response(response) {
            self.response_code = Some(summary.code);
            self.answers = summary.answers;
        }
        self.authenticated_data = response.get(3).is_some_and(|flags| flags & 0x20 != 0);
    }
    fn rule(&mut self, matched: BlockMatch) {
        self.matched_rule = Some(matched.rule);
        self.rule_source = Some(matched.source);
        self.rule_type = Some(matched.rule_type);
        self.allowlist_rule = matched.allowlist_rule;
        self.important_overrode = matched.important_overrode;
    }
}

pub(super) fn ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(ip) => {
            let digits = format!("{:032x}", u128::from(ip));
            let mut out = String::with_capacity(72);
            for c in digits.chars().rev() {
                out.push(c);
                out.push('.');
            }
            out.push_str("ip6.arpa");
            out
        }
    }
}
fn normalize(domain: &str, qtype: u16) -> Result<String, String> {
    let domain = domain
        .trim()
        .strip_suffix('.')
        .unwrap_or(domain.trim())
        .to_ascii_lowercase();
    if qtype == 12
        && let Ok(ip) = domain.parse()
    {
        return Ok(ptr_name(ip));
    }
    if domain.is_empty()
        || domain.len() > 253
        || domain.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || b == b'-'
                        || (matches!(qtype, 16 | 33) && b == b'_')
                })
        })
    {
        return Err("无效的 DNS 查询名称".into());
    }
    Ok(domain)
}

pub(crate) struct TraceUpstreams {
    pub(super) primary: Arc<Vec<RuntimeUpstream>>,
    pub(super) fallback: Arc<Vec<RuntimeUpstream>>,
    pub(super) routes: Arc<UpstreamRoutes>,
}

fn select_route<T: Clone>(
    routes: &UpstreamRoutes<T>,
    global: &[T],
    domain: &str,
    client: Option<IpAddr>,
    private_reverse: bool,
) -> (Option<String>, Vec<T>) {
    let pool = match client {
        Some(ip) if !private_reverse => routes.select(domain, ip),
        _ => routes.select_domain(domain),
    };
    match pool {
        Some(pool) => (Some(pool.key().into()), pool.upstreams.clone()),
        None => (None, global.to_vec()),
    }
}

pub(crate) fn trace(
    config: &AppConfig,
    filter: &FilterRuntime,
    cache: Option<&DnsCacheStore>,
    live: Option<&TraceUpstreams>,
    paused: bool,
    request: TraceRequest,
) -> Result<EnhancedDnsDiagnosticReport, String> {
    let (record, qtype) = parse_query_type(&request.query_type)?;
    let name = normalize(&request.domain, qtype)?;
    let client = parse_client_ip(request.client_ip.as_deref())?;
    let packet = build_query(&name, qtype)?;
    let parsed = parse_query(&packet)?;
    let q = &parsed.question;
    let mut report = EnhancedDnsDiagnosticReport {
        domain: request.domain,
        normalized_domain: name.clone(),
        query_type: record.into(),
        mode: request.mode,
        client_ip: client.map(|ip| ip.to_string()),
        client_policy: "filter".into(),
        client_policy_source: None,
        final_status: "allowed".into(),
        final_detail: "本地策略允许查询".into(),
        matched_rule: None,
        rule_source: None,
        rule_type: None,
        allowlist_rule: None,
        important_overrode: false,
        route_source: "local".into(),
        route_rule: None,
        selected_upstreams: vec![],
        cache_status: "bypassed".into(),
        cache_ttl_remaining: None,
        steps: STAGES
            .iter()
            .map(|(s, t)| DiagnosticStep {
                stage: s.to_string(),
                title: t.to_string(),
                status: "skip".into(),
                detail: "本次查询未进入此阶段".into(),
                duration_ms: None,
            })
            .collect(),
        answers: vec![],
        response_code: None,
        authenticated_data: false,
        upstreams: vec![],
    };
    if let Some(ip) = client {
        let access = ClientAccess::from_config(config)?.policy(ip);
        if access == "denied" {
            report.mark("access_control", "block", "客户端访问被拒绝");
            report.finish("refused", "客户端访问被拒绝");
            report.answer(&build_error_response(&packet, RCODE_REFUSED).expect("查询已校验"));
            return Ok(report);
        }
        report.mark("access_control", "pass", "客户端允许访问");
    }
    if let Some(target) = filter.rewrites.lookup(&name) {
        report.answer(&build_rewrite_response(&packet, q, &target));
        report.mark("rewrites", "match", "命中本地重写或 hosts");
        report.finish("rewrite", "命中本地重写或 hosts");
        return Ok(report);
    }
    report.mark("rewrites", "pass", "未命中本地重写");
    let decision = client.map(|ip| filter.client_filtering.decision(ip));
    let bypass = decision
        .as_ref()
        .is_some_and(|d| d.mode == ClientFilteringMode::Bypass);
    if let Some(d) = &decision {
        report.client_policy_source = d.source.map(str::to_owned);
        report.client_policy = if bypass { "bypass" } else { "filter" }.into();
        report.mark(
            "client_policy",
            if d.source.is_some() { "match" } else { "pass" },
            d.profile,
        );
    }
    if paused {
        report.finish("paused", "过滤保护已暂停");
    } else if bypass {
        report.finish("bypassed", "客户端策略绕过过滤");
    }
    report.mark(
        "protection_pause",
        if paused { "match" } else { "pass" },
        if paused {
            "过滤保护已暂停"
        } else {
            "过滤保护未暂停"
        },
    );
    let filtering = !paused && !bypass;
    if filtering {
        if let Some(service) = decision.as_ref().and_then(|d| d.blocked_service(&name)) {
            report.mark("family_policy", "block", service);
            report.finish("blocked", format!("家庭策略拦截 {service}"));
            report.matched_rule = Some(format!("service:{service}"));
            report.rule_source = Some(format!("家庭策略：{service}"));
            report.rule_type = Some("service".into());
            report.answer(&build_block_response(&packet, q, &filter.blocking));
            return Ok(report);
        }
        if let Some(target) = decision.as_ref().and_then(|d| d.safe_search_target(&name)) {
            report.mark("family_policy", "match", target);
            report.finish("rewrite", "安全搜索重定向");
            report.answer(&build_cname_response(&packet, q, target));
            return Ok(report);
        }
        report.mark("family_policy", "pass", "无家庭策略应答");
        if let Some(rule) = filter.rules.blocking_match(&name, qtype) {
            if let Some(action) = &rule.dnsrewrite {
                report.answer(&build_dnsrewrite_response(
                    &packet,
                    q,
                    action,
                    &filter.blocking,
                ));
                report.finish("rewrite", action.describe());
                report.mark("filter_rules", "match", &rule.rule);
            } else {
                report.answer(&build_block_response(&packet, q, &filter.blocking));
                report.finish("blocked", &rule.rule);
                report.mark("filter_rules", "block", &rule.rule);
            }
            report.rule(rule);
            return Ok(report);
        }
        if let Some(allow) = filter.rules.allowing_rule(&name, qtype) {
            report.mark("filter_rules", "match", &allow);
            report.allowlist_rule = Some(allow);
        } else {
            report.mark("filter_rules", "pass", "未命中过滤规则");
        }
    }
    let private = config.private_reverse_dns_enabled && is_local_reverse_name(&name);
    let (route_key, labels, primary) = if let Some(live) = live {
        let (key, servers) = select_route(&live.routes, &live.primary, &name, client, private);
        let labels = servers.iter().map(|s| s.label().to_owned()).collect();
        (key, labels, servers)
    } else {
        // 停服预览复用工作线程的路由选择，只解析配置，不初始化任何网络传输。
        let routes = UpstreamRoutes::from_config_with(config, std::convert::identity)?;
        let (key, servers) =
            select_route(&routes, &config.upstream_servers()?, &name, client, private);
        (
            key,
            servers.iter().map(format_upstream_server).collect(),
            Vec::new(),
        )
    };
    if private && route_key.is_none() {
        report.mark("private_reverse", "match", "私网反查在本地终止");
        report.finish("allowed", "私网反查由本地返回 NXDOMAIN");
        report.answer(&build_dnsrewrite_response(
            &packet,
            q,
            &DnsRewriteAction::RCode(RCODE_NXDOMAIN),
            &filter.blocking,
        ));
        return Ok(report);
    }
    report.mark(
        "private_reverse",
        "pass",
        if private {
            "匹配专用反查分流"
        } else {
            "允许选择上游"
        },
    );
    let routed = route_key.is_some();
    report.route_source = match route_key.as_deref() {
        Some(k) if k.starts_with("client:") => "client_rule",
        Some(_) => "domain_rule",
        None => "global",
    }
    .into();
    report.route_rule = route_key
        .as_deref()
        .and_then(|k| k.split_once(':'))
        .map(|(_, v)| v.into());
    report.selected_upstreams = labels;
    report.mark(
        "upstream_route",
        if routed { "match" } else { "pass" },
        report.selected_upstreams.join(", "),
    );
    let scope = cache_scope(route_key.as_deref(), !bypass);
    let hit = QueryCacheKey::from_query(&parsed)
        .and_then(|k| cache?.peek(&k.with_route(scope.as_deref()), current_second()));
    let mut response = None;
    if let Some((bytes, remaining)) = hit {
        report.cache_status = if remaining == 0 { "stale" } else { "hit" }.into();
        report.cache_ttl_remaining = Some(remaining);
        report.mark("cache", "match", format!("剩余 TTL {remaining} 秒"));
        report.finish("cached", "由内存缓存应答");
        response =
            prepare_cached_response(&bytes, &packet, remaining.clamp(1, u32::MAX.into()) as u32);
    } else {
        report.cache_status = if config.dns_cache_enabled {
            "miss"
        } else {
            "disabled"
        }
        .into();
        report.mark(
            "cache",
            if config.dns_cache_enabled {
                "pass"
            } else {
                "skip"
            },
            report.cache_status.clone(),
        );
    }
    if request.mode == Mode::Resolve && live.is_none() {
        report.finish("stopped", "DNS 服务未运行");
        return Ok(report);
    }
    if request.mode == Mode::Resolve
        && let Some(live) = live
        && (response.is_none() || request.probe_all_upstreams)
    {
        let fallback = if routed {
            &[][..]
        } else {
            live.fallback.as_slice()
        };
        if request.probe_all_upstreams {
            report.upstreams =
                test_upstreams(&packet, primary.iter().chain(fallback).cloned().collect());
        }
        if response.is_none() {
            let start = Instant::now();
            let result = forward_query_with_fallback(
                &packet,
                &primary,
                fallback,
                &config.upstream_mode,
                &AtomicUsize::new(0),
                &AtomicUsize::new(0),
                &Arc::new(Mutex::new(DnsStats::default())),
                &Arc::new(UpstreamTraffic::default()),
            );
            match result {
                Ok(r) => {
                    let code = r.response[3] & 0x0f;
                    let detail = format!("上游 {} 应答，RCODE {code}", r.upstream);
                    match code {
                        RCODE_REFUSED => report.finish("refused", &detail),
                        RCODE_NOERROR | RCODE_NXDOMAIN if report.final_status == "allowed" => {
                            report.finish("allowed", &detail)
                        }
                        RCODE_NOERROR | RCODE_NXDOMAIN => (),
                        _ => report.finish("failed", &detail),
                    }
                    report.mark(
                        "upstream_forward",
                        if matches!(code, RCODE_NOERROR | RCODE_NXDOMAIN) {
                            "pass"
                        } else {
                            "warn"
                        },
                        detail,
                    );
                    response = Some(r.response);
                }
                Err(error) => {
                    report.mark("upstream_forward", "error", &error);
                    report.finish("failed", error);
                }
            }
            report.steps[9].duration_ms = Some(start.elapsed().as_millis() as u64);
        }
    }
    if let Some(bytes) = response {
        if filtering && let Some(block) = response_protection_block(filter, q, &bytes, routed) {
            report.mark("response_protection", "block", &block.rule_match.rule);
            report.finish("blocked", &block.rule_match.rule);
            report.rule(block.rule_match);
            report.answer(&build_block_response(&packet, q, &filter.blocking));
        } else {
            report.answer(&bytes);
            if filtering {
                report.mark("response_protection", "pass", "响应通过 CNAME 与重绑定复检");
            }
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::{cache::DnsCacheConfig, filter_runtime::build_filter_runtime};
    use std::net::UdpSocket;
    fn trace(
        c: &AppConfig,
        filter: &FilterRuntime,
        cache: Option<&DnsCacheStore>,
        running: bool,
        paused: bool,
        request: TraceRequest,
    ) -> Result<EnhancedDnsDiagnosticReport, String> {
        let live = if running && request.mode == Mode::Resolve {
            let init = |servers| {
                Arc::new(super::super::upstream::build_runtime_upstreams_with_dnssec(
                    servers,
                    &[],
                    c.dnssec_enabled,
                ))
            };
            Some(TraceUpstreams {
                primary: init(c.upstream_servers()?),
                fallback: init(c.fallback_servers()?),
                routes: Arc::new(UpstreamRoutes::from_config(c)?),
            })
        } else {
            None
        };
        super::trace(c, filter, cache, live.as_ref(), paused, request)
    }

    fn query(name: &str, t: &str, mode: Mode) -> TraceRequest {
        TraceRequest {
            domain: name.into(),
            query_type: t.into(),
            client_ip: None,
            mode,
            probe_all_upstreams: false,
        }
    }
    fn config(upstream: String) -> AppConfig {
        AppConfig {
            upstream_dns: upstream,
            fallback_dns: String::new(),
            dnssec_enabled: false,
            system_hosts_enabled: false,
            ..Default::default()
        }
    }
    #[test]
    fn all_record_types_ptr_and_service_labels_in_preview_emit_no_dns_packets() {
        let trap = UdpSocket::bind("127.0.0.1:0").unwrap();
        trap.set_nonblocking(true).unwrap();
        // 主上游需要 bootstrap。若预览提前构建了真正的解析器，这个监听器也会收到包。
        let mut config = config("resolver.test:53".into());
        config.bootstrap_dns = trap.local_addr().unwrap().to_string();
        let filter = build_filter_runtime(&config, "");
        for (t, qtype) in [
            ("A", 1),
            ("AAAA", 28),
            ("CNAME", 5),
            ("HTTPS", 65),
            ("MX", 15),
            ("NS", 2),
            ("PTR", 12),
            ("SOA", 6),
            ("SRV", 33),
            ("SVCB", 64),
            ("TXT", 16),
        ] {
            let name = match t {
                "PTR" => "192.168.1.7",
                "SRV" => "_sip._tcp.example",
                "TXT" => "_dmarc.example",
                _ => "Example.NET.",
            };
            let mut req = query(name, t, Mode::Preview);
            req.probe_all_upstreams = true;
            let report = trace(&config, &filter, None, true, false, req).unwrap();
            assert_eq!(parse_query_type(&report.query_type).unwrap().1, qtype);
            assert_eq!(
                report
                    .steps
                    .iter()
                    .map(|s| s.stage.as_str())
                    .collect::<Vec<_>>(),
                STAGES.map(|(s, _)| s)
            );
            assert!(report.upstreams.is_empty());
            assert_eq!(report.steps[9].status, "skip");
            if t == "PTR" {
                assert_eq!(report.normalized_domain, "7.1.168.192.in-addr.arpa");
                assert_eq!(report.response_code, Some(3));
            }
        }
        assert_eq!(
            normalize("2001:db8::1", 12).unwrap(),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
        assert!(normalize("_bad.example", 1).is_err());
        assert_eq!(
            trap.recv_from(&mut [0; 64]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        let camel:TraceRequest=serde_json::from_value(serde_json::json!({"domain":"x","queryType":"A","clientIp":"::1","probeAllUpstreams":true})).unwrap();
        assert_eq!(camel.mode, Mode::Resolve);
        assert!(camel.probe_all_upstreams);
        let snake: TraceRequest =
            serde_json::from_value(serde_json::json!({"domain":"x","query_type":"A"})).unwrap();
        assert!(!snake.probe_all_upstreams);
    }
    #[test]
    fn client_routing_precedes_domain_rules_and_private_reverse_stays_local() {
        let mut c = config("1.1.1.1".into());
        c.domain_upstream_rules = "*.example.org => 192.168.1.2".into();
        c.client_upstream_rules = "192.168.1.0/24 => 192.168.1.3".into();
        let f = build_filter_runtime(&c, "");
        for (client, source, selected) in [
            (None, "domain_rule", "192.168.1.2:53"),
            (Some("192.168.1.17"), "client_rule", "192.168.1.3:53"),
        ] {
            let mut req = query("www.example.org", "A", Mode::Preview);
            req.client_ip = client.map(str::to_owned);
            let r = trace(&c, &f, None, true, false, req).unwrap();
            assert_eq!(r.route_source, source);
            assert_eq!(r.selected_upstreams, [selected]);
        }
        let mut req = query("10.0.0.2", "PTR", Mode::Resolve);
        req.client_ip = Some("192.168.1.17".into());
        req.probe_all_upstreams = true;
        let r = trace(&c, &f, None, true, false, req).unwrap();
        assert_eq!(r.route_source, "local");
        assert!(r.upstreams.is_empty());
    }
    #[test]
    fn diagnostics_peek_at_fresh_and_stale_cache_without_changing_metrics_or_refresh() {
        let mut c = config("127.0.0.1:9".into());
        c.dns_cache_optimistic = true;
        c.dns_cache_optimistic_max_stale_seconds = 120;
        let cache = DnsCacheStore::from_config(DnsCacheConfig::from_config(&c), 1).unwrap();
        let filter = build_filter_runtime(&c, "");
        let packet = build_query("cache.example", 1).unwrap();
        let parsed = parse_query(&packet).unwrap();
        let key = QueryCacheKey::from_query(&parsed).unwrap();
        let response = build_cname_response(&packet, &parsed.question, "target.example");
        for (age, status) in [(10, "hit"), (62, "stale")] {
            cache.insert_with_ttl(key.clone(), response.clone(), current_second() - age, 60);
            let before = cache.stats_snapshot();
            let report = trace(
                &c,
                &filter,
                Some(&cache),
                true,
                false,
                query("cache.example", "A", Mode::Resolve),
            )
            .unwrap();
            assert_eq!(report.cache_status, status);
            assert_eq!(report.final_status, "cached");
            assert_eq!(report.answers[0].value, "target.example");
            assert!(report.cache_ttl_remaining.unwrap() <= 50);
            let after = cache.stats_snapshot();
            assert_eq!(
                (before.hits, before.misses, before.stale_hits),
                (after.hits, after.misses, after.stale_hits)
            );
        }
    }
    #[test]
    fn resolve_rechecks_actual_upstream_rebinding_and_cname_answers() {
        for cname in [false, true] {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let c = config(socket.local_addr().unwrap().to_string());
            let f = build_filter_runtime(&c, "||blocked.example^");
            let peer = std::thread::spawn(move || {
                let mut buf = [0u8; 2048];
                let (n, client) = socket.recv_from(&mut buf).unwrap();
                let packet = &buf[..n];
                let q = parse_query(packet).unwrap().question;
                let response = if cname {
                    build_cname_response(packet, &q, "blocked.example")
                } else {
                    build_rewrite_response(
                        packet,
                        &q,
                        &crate::dns::rewrites::RewriteTarget {
                            ipv4: Some("192.168.7.1".parse().unwrap()),
                            ipv6: None,
                        },
                    )
                };
                socket.send_to(&response, client).unwrap();
            });
            let r = trace(
                &c,
                &f,
                None,
                true,
                false,
                query("public.example", "A", Mode::Resolve),
            )
            .unwrap();
            peer.join().unwrap();
            assert_eq!(r.steps[9].status, "pass");
            assert_eq!(r.steps[10].status, "block");
            assert_eq!(r.final_status, "blocked");
        }
    }
    #[test]
    fn probe_all_queries_candidates_concurrently_and_reuses_cached_final_answer() {
        let peers: Vec<_> = (0..2)
            .map(|_| {
                let s = UdpSocket::bind("127.0.0.1:0").unwrap();
                s.set_read_timeout(Some(std::time::Duration::from_secs(4)))
                    .unwrap();
                s
            })
            .collect();
        let mut c = config(peers[0].local_addr().unwrap().to_string());
        c.fallback_dns = peers[1].local_addr().unwrap().to_string();
        let filter = build_filter_runtime(&c, "");
        let cache = DnsCacheStore::from_config(DnsCacheConfig::from_config(&c), 1).unwrap();
        let packet = build_query("probe.example", 1).unwrap();
        let parsed = parse_query(&packet).unwrap();
        let key = QueryCacheKey::from_query(&parsed).unwrap();
        let response = build_cname_response(&packet, &parsed.question, "cached.example");
        cache.insert_with_ttl(key, response, current_second(), 60);
        let mut req = query("probe.example", "A", Mode::Resolve);
        req.probe_all_upstreams = true;
        std::thread::scope(|scope| {
            let worker =
                scope.spawn(|| trace(&c, &filter, Some(&cache), true, false, req).unwrap());
            // 收齐两个请求才发送任何响应，串行探测无法通过。
            let requests: Vec<_> = peers
                .iter()
                .map(|s| {
                    let mut buf = [0; 512];
                    let (n, addr) = s.recv_from(&mut buf).unwrap();
                    (s, buf[..n].to_vec(), addr)
                })
                .collect();
            for (s, q, addr) in requests {
                let answer = build_error_response(&q, 0).unwrap();
                s.send_to(&answer, addr).unwrap();
            }
            let report = worker.join().unwrap();
            assert_eq!(report.final_status, "cached");
            assert_eq!(report.upstreams.len(), 2);
            assert!(
                report
                    .upstreams
                    .iter()
                    .all(|u| u.success && u.latency_ms.is_some())
            );
        });
    }
}
