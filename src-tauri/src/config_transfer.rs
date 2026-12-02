#[cfg(feature = "desktop")]
use std::path::PathBuf;
#[cfg(any(feature = "desktop", feature = "web-admin"))]
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, path::Path};

#[cfg(feature = "desktop")]
use serde::Serialize;
#[cfg(any(feature = "desktop", feature = "web-admin"))]
use serde_json::{Value, json};

#[cfg(test)]
use crate::config::CURRENT_CONFIG_SCHEMA_VERSION;
use crate::config::{AppConfig, migrate_config};
#[cfg(any(feature = "desktop", feature = "web-admin"))]
use crate::dns::RuntimeStatus;

pub(crate) const MAX_IMPORT_BYTES: u64 = 4 * 1024 * 1024;
#[cfg(feature = "desktop")]
const MAX_CSV_EXPORT_BYTES: usize = 32 * 1024 * 1024;

#[cfg(feature = "desktop")]
pub(crate) async fn export_config_file(path: String, config: AppConfig) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        config.validate()?;
        write_json(Path::new(&path), &config)
    })
    .await
    .map_err(|error| format!("导出配置任务异常：{error}"))?
}

#[cfg(feature = "desktop")]
pub(crate) async fn import_config_file(path: String) -> Result<AppConfig, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let path = PathBuf::from(path);
        read_imported_config_file(&path)
    })
    .await
    .map_err(|error| format!("导入配置任务异常：{error}"))?
}

pub(crate) fn read_imported_config_file(path: &Path) -> Result<AppConfig, String> {
    let metadata = fs::metadata(path).map_err(|error| format!("读取配置文件失败：{error}"))?;
    if !metadata.is_file() {
        return Err("配置路径必须指向普通文件".to_string());
    }
    if metadata.len() > MAX_IMPORT_BYTES {
        return Err("配置文件超过 4 MiB，已拒绝导入".to_string());
    }
    let content = fs::read_to_string(path)
        .map_err(|error| format!("配置文件必须是有效的 UTF-8 文本：{error}"))?;
    parse_imported_config(&content)
}

pub(crate) fn parse_imported_config(content: &str) -> Result<AppConfig, String> {
    let mut config: AppConfig = crate::config::decode_config(content)
        .map_err(|error| format!("配置 JSON 无法导入：{error}"))?;
    migrate_config(&mut config, None)?;
    config.validate()?;
    Ok(config)
}

#[cfg(feature = "desktop")]
pub(crate) async fn export_diagnostic_file(
    path: String,
    config: AppConfig,
    status: Option<RuntimeStatus>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let report = diagnostic_report(config, status);
        write_json(Path::new(&path), &report)
    })
    .await
    .map_err(|error| format!("导出诊断信息任务异常：{error}"))?
}

#[cfg(any(feature = "desktop", feature = "web-admin"))]
pub(crate) fn diagnostic_report(mut config: AppConfig, status: Option<RuntimeStatus>) -> Value {
    redact_config(&mut config);
    let sanitized_status = status.map(sanitize_status);
    json!({
        "format": "dnsblackhole-diagnostic-v1",
        "generated_at_unix": unix_now(),
        "application": {
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        },
        "privacy": "域名、客户端地址、访问列表、代理地址、上游地址、规则内容和过滤器 URL 已隐藏",
        "config": config,
        "runtime": sanitized_status,
    })
}

#[cfg(feature = "desktop")]
pub(crate) async fn export_query_log_file(path: String, content: String) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        if content.len() > MAX_CSV_EXPORT_BYTES {
            return Err("查询日志导出内容超过 32 MiB，请缩小筛选范围".to_string());
        }
        let path = PathBuf::from(path);
        if path.as_os_str().is_empty() {
            return Err("请选择导出文件位置".to_string());
        }
        fs::write(path, content.as_bytes()).map_err(|error| format!("写入查询日志失败：{error}"))
    })
    .await
    .map_err(|error| format!("导出查询日志任务异常：{error}"))?
}

#[cfg(any(feature = "desktop", feature = "web-admin", test))]
fn redact_config(config: &mut AppConfig) {
    redact_lines(&mut config.upstream_dns);
    redact_lines(&mut config.fallback_dns);
    redact_lines(&mut config.bootstrap_dns);
    redact_lines(&mut config.domain_upstream_rules);
    redact_lines(&mut config.client_upstream_rules);
    redact_lines(&mut config.client_filtering_rules);
    redact_lines(&mut config.client_policy_groups);
    redact_lines(&mut config.family_blocked_services);
    redact_lines(&mut config.allowed_clients);
    redact_lines(&mut config.blocked_clients);
    redact_lines(&mut config.rebinding_allowed_domains);
    redact_lines(&mut config.dns_rewrites);
    redact_lines(&mut config.client_names);
    redact_lines(&mut config.query_log_ignored_domains);
    redact_lines(&mut config.statistics_ignored_domains);
    redact_lines(&mut config.blacklist);
    config.listen_host = "<已隐藏>".to_string();
    config.listen_ipv6_host = "<已隐藏>".to_string();
    config.monitoring_api_listen_host = "<已隐藏>".to_string();
    config.monitoring_api_token = redact_value(&config.monitoring_api_token);
    config.blocking_custom_ipv4 = redact_value(&config.blocking_custom_ipv4);
    config.blocking_custom_ipv6 = redact_value(&config.blocking_custom_ipv6);
    config.filter_proxy_url = redact_value(&config.filter_proxy_url);
    config.filter_system_proxy_url = redact_value(&config.filter_system_proxy_url);
    for filter in &mut config.filters {
        filter.name = "<已隐藏>".into();
        filter.id = "<已隐藏>".into();
        filter.url = "<已隐藏>".to_string();
        if filter.last_error.is_some() {
            filter.last_error = Some("<已隐藏错误详情>".to_string());
        }
    }
}

#[cfg(any(feature = "desktop", feature = "web-admin"))]
fn sanitize_status(status: RuntimeStatus) -> Value {
    let stats = status.stats;
    let totals = stats.traffic_totals;
    let traffic: Vec<_> = stats
        .traffic
        .iter()
        .map(|b| {
            json!({
                "minute": b.minute, "queries": b.queries, "blocked": b.blocked, "bytes": b.bytes
            })
        })
        .collect();
    // 诊断文件只导出明确列出的计数器，新增运行状态字段默认不公开。
    let mut counters = serde_json::Map::new();
    for (name, value) in [
        ("queries", stats.queries),
        ("blocked", stats.blocked),
        ("forwarded", stats.forwarded),
        ("failed", stats.failed),
        ("access_denied_total", stats.access_denied_total),
        ("rate_limited_total", stats.rate_limited_total),
        ("refused_any_total", stats.refused_any_total),
        ("rebinding_blocked_total", stats.rebinding_blocked_total),
        (
            "cname_cloaking_blocked_total",
            stats.cname_cloaking_blocked_total,
        ),
        ("dropped_udp_total", stats.dropped_udp_total),
        ("invalid_query_total", stats.invalid_query_total),
        (
            "worker_queue_dropped_total",
            stats.worker_queue_dropped_total,
        ),
        (
            "persistence_queue_dropped_total",
            stats.persistence_queue_dropped_total,
        ),
        (
            "upstream_task_queue_rejected_total",
            stats.upstream_task_queue_rejected_total,
        ),
        (
            "tcp_connection_rejected_total",
            stats.tcp_connection_rejected_total,
        ),
        ("cache_hits", stats.cache_hits),
        ("cache_misses", stats.cache_misses),
        ("cache_stale_hits", stats.cache_stale_hits),
        ("cache_refresh_started", stats.cache_refresh_started),
        ("cache_refresh_completed", stats.cache_refresh_completed),
        ("cache_refresh_failed", stats.cache_refresh_failed),
        ("cache_prefetch_started", stats.cache_prefetch_started),
        ("cache_prefetch_completed", stats.cache_prefetch_completed),
        ("cache_prefetch_failed", stats.cache_prefetch_failed),
        ("cache_insertions", stats.cache_insertions),
        ("cache_evictions", stats.cache_evictions),
        ("cache_entries", stats.cache_entries),
        ("cache_bytes", stats.cache_bytes),
    ] {
        counters.insert(name.into(), Value::from(value));
    }
    counters.insert("started_at".into(), json!(stats.started_at));
    counters.insert(
        "dashboard_started_at".into(),
        json!(stats.dashboard_started_at),
    );
    counters.insert("dashboard_ended_at".into(), json!(stats.dashboard_ended_at));
    counters.insert("traffic".into(), Value::Array(traffic));
    for name in [
        "query_domains",
        "blocked_domains",
        "client_requests",
        "client_blocked",
        "blocklist_hits",
        "domain_traffic",
        "client_traffic",
    ] {
        counters.insert(name.into(), json!({}));
    }
    counters.insert("security_events".into(), json!([]));
    for (name, value) in [
        ("last_query", stats.last_query),
        ("last_blocked", stats.last_blocked),
        ("last_error", stats.last_error),
    ] {
        counters.insert(name.into(), json!(value.map(|_| "<已隐藏>")));
    }
    counters.insert(
        "upstream_requests".into(),
        Value::Array(
            stats
                .upstream_requests
                .into_iter()
                .map(|entry| json!({"upstream":"<已隐藏>", "requests":entry.requests}))
                .collect(),
        ),
    );
    counters.insert(
        "upstream_avg_latency".into(),
        Value::Array(
            stats
                .upstream_avg_latency
                .into_iter()
                .map(|entry| json!({"upstream":"<已隐藏>", "avg_ms":entry.avg_ms}))
                .collect(),
        ),
    );
    counters.insert(
        "traffic_totals".into(),
        json!({
                "client_bytes_in": totals.client_bytes_in,
                "client_bytes_out": totals.client_bytes_out,
                "upstream_bytes_out": totals.upstream_bytes_out,
                "upstream_bytes_in": totals.upstream_bytes_in,
                "cache_saved_bytes": totals.cache_saved_bytes,
        }),
    );
    json!({
        "running": status.running,
        "listen_addr": "<已隐藏>",
        "upstream_dns": "<已隐藏>",
        "protection_paused": status.protection_paused,
        "protection_paused_until": status.protection_paused_until,
        "error": status.error.as_ref().map(|_| "<已隐藏错误详情>"),
        "summary": {
            "block_rules": status.summary.block_rules,
            "allow_rules": status.summary.allow_rules,
            "ignored_rules": status.summary.ignored_rules,
            "ignored_comment_rules": status.summary.ignored_comment_rules,
            "ignored_regex_rules": status.summary.ignored_regex_rules,
            "ignored_unsupported_rules": status.summary.ignored_unsupported_rules,
            "ignored_invalid_rules": status.summary.ignored_invalid_rules,
        },
        "stats": counters,
    })
}

#[cfg(any(feature = "desktop", feature = "web-admin", test))]
fn redact_lines(value: &mut String) {
    let count = value
        .lines()
        .filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#') && !line.starts_with('!')
        })
        .count();
    *value = if count == 0 {
        String::new()
    } else {
        format!("<已隐藏 {count} 行>")
    };
}

#[cfg(any(feature = "desktop", feature = "web-admin", test))]
fn redact_value(value: &str) -> String {
    if value.trim().is_empty() {
        String::new()
    } else {
        "<已隐藏>".to_string()
    }
}

#[cfg(feature = "desktop")]
fn write_json(path: &Path, value: &impl Serialize) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err("请选择导出文件位置".to_string());
    }
    let mut content =
        serde_json::to_vec_pretty(value).map_err(|error| format!("序列化导出内容失败：{error}"))?;
    content.push(b'\n');
    fs::write(path, content).map_err(|error| format!("写入导出文件失败：{error}"))
}

#[cfg(any(feature = "desktop", feature = "web-admin"))]
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_export_removes_private_fields() {
        let mut config = AppConfig {
            upstream_dns: "https://token@example.test/dns-query".to_string(),
            allowed_clients: "192.168.1.0/24".to_string(),
            blacklist: "||private.example^".to_string(),
            filter_proxy_url: "http://user:pass@proxy.test".to_string(),
            monitoring_api_token: "monitoring-secret-value".to_string(),
            ..AppConfig::default()
        };
        redact_config(&mut config);
        let json = serde_json::to_string(&config).unwrap();

        assert!(!json.contains("token@example"));
        assert!(!json.contains("monitoring-secret-value"));
        assert!(!json.contains("192.168.1.0"));
        assert!(!json.contains("private.example"));
        assert!(!json.contains("user:pass"));
        assert!(json.contains("已隐藏"));
    }

    #[cfg(any(feature = "desktop", feature = "web-admin"))]
    #[test]
    fn full_diagnostic_json_contains_no_private_keys_or_values() {
        use crate::dns::{
            self, DnsStats, DnsTransport, SecurityEvent, SecurityEventType, UpstreamLatencyStat,
            UpstreamRequestStat,
        };
        let domain = "canary-private.example";
        let v4 = "192.0.2.173";
        let v6 = "2001:db8::cafe:17";
        let proxy = "https://canary-user:canary-password@canary-proxy.example";
        let token = "canary-monitor-token";
        let mut config = AppConfig {
            listen_host: v4.into(),
            listen_ipv6_host: v6.into(),
            upstream_dns: format!("https://{domain}/dns-query"),
            bootstrap_dns: v4.into(),
            allowed_clients: v6.into(),
            dns_rewrites: format!("{domain} {v4}"),
            family_blocked_services: domain.into(),
            client_names: format!("{v6} {domain}"),
            filter_proxy_url: proxy.into(),
            filter_system_proxy_url: proxy.into(),
            monitoring_api_token: token.into(),
            ..Default::default()
        };
        config.filters[0].id = domain.into();
        config.filters[0].name = domain.into();
        config.filters[0].url = format!("https://{domain}/{token}");
        config.filters[0].last_error = Some(proxy.into());
        let stats = DnsStats {
            queries: 123,
            last_query: Some(domain.into()),
            last_blocked: Some(domain.into()),
            last_error: Some(proxy.into()),
            domain_traffic: [(domain.into(), 31)].into(),
            client_traffic: [(v6.into(), 12)].into(),
            query_domains: [(domain.into(), 1)].into(),
            blocked_domains: [(domain.into(), 1)].into(),
            client_requests: [(v4.into(), 1)].into(),
            client_blocked: [(v6.into(), 1)].into(),
            blocklist_hits: [(domain.into(), 1)].into(),
            upstream_requests: vec![UpstreamRequestStat {
                upstream: proxy.into(),
                requests: 1,
            }],
            upstream_avg_latency: vec![UpstreamLatencyStat {
                upstream: v4.into(),
                avg_ms: 3,
            }],
            security_events: [SecurityEvent {
                event_type: SecurityEventType::AccessDenied,
                protocol: DnsTransport::Udp,
                client_ip: v6.into(),
                reason: domain.into(),
                first_seen_at: 1,
                last_seen_at: 1,
                count: 1,
            }]
            .into(),
            ..Default::default()
        };
        let status = dns::empty_status(
            &config,
            true,
            None,
            Default::default(),
            stats,
            Some(domain.into()),
        );
        let json = diagnostic_report(config, Some(status));
        assert_eq!(json["runtime"]["stats"]["queries"], 123);
        fn assert_clean(value: &Value, markers: &[&str]) {
            let check = |s: &str| {
                for marker in markers {
                    assert!(!s.contains(marker), "{marker}");
                }
            };
            match value {
                Value::Object(fields) => {
                    for (key, v) in fields {
                        check(key);
                        assert_clean(v, markers);
                    }
                }
                Value::Array(items) => {
                    for v in items {
                        assert_clean(v, markers);
                    }
                }
                Value::String(s) => check(s),
                _ => {}
            }
        }
        let markers = [
            domain,
            v4,
            v6,
            "canary-user",
            "canary-password",
            "canary-proxy.example",
            token,
        ];
        assert_clean(&json, &markers);
        let serialized = serde_json::to_string(&json).unwrap();
        assert!(markers.iter().all(|m| !serialized.contains(m)));
        for field in ["domain_traffic", "client_traffic"] {
            assert!(
                json["runtime"]["stats"][field]
                    .as_object()
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn future_config_backup_is_not_silently_downgraded() {
        let config = AppConfig {
            schema_version: CURRENT_CONFIG_SCHEMA_VERSION + 1,
            ..AppConfig::default()
        };
        let json = serde_json::to_string(&config).unwrap();

        let error = parse_imported_config(&json).unwrap_err();
        assert!(error.contains("高于当前支持的版本"));
    }
}
