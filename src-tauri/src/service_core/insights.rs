use super::*;
use crate::database::ClientCounts;
use crate::dns::{ClientAccess, ClientFilteringPolicies, PtrResolvers};
use std::collections::HashMap;
#[derive(Deserialize)]
pub(crate) struct InsightsRequest {
    pub hours: Option<u64>,
    pub limit: Option<usize>,
}
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct ClientInsightsResponse {
    window_hours: u32,
    total_clients: usize,
    anonymized: bool,
    clients: Vec<ClientInsightItem>,
}
#[derive(Debug, Serialize, Deserialize)]
struct ClientInsightItem {
    client_ip: String,
    display_name: String,
    name_source: String,
    queries: u64,
    blocked: u64,
    client_bytes: String,
    upstream_bytes: String,
    cache_saved_bytes: String,
    policy_profile: String,
    policy_source: Option<String>,
    policy_scheduled: bool,
    access_status: String,
}

fn is_network_base(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.octets()[3] == 0,
        IpAddr::V6(v) => !v.is_loopback() && u128::from(v) as u64 == 0,
    }
}
pub(crate) fn client_insights(
    state: &AppState,
    request: InsightsRequest,
) -> Result<ClientInsightsResponse, String> {
    let config = state.current_config()?;
    let hours = resolve_statistics_hours(
        request.hours.map(|h| u32::try_from(h).unwrap_or(u32::MAX)),
        config.statistics_retention_hours,
    );
    let limit = request.limit.unwrap_or(200).min(500);
    let (total_clients, rows) = if config.statistics_enabled {
        state.database.client_counts_window(
            hours,
            config.statistics_retention_hours == 0,
            config.anonymize_client_ip,
            limit,
        )?
    } else {
        let stats = state.stats.lock().map_err(|_| "客户端统计不可读")?;
        let mut rows = stats
            .client_requests
            .iter()
            .map(|(ip, &queries)| {
                let upstream = stats
                    .client_upstream_bytes
                    .get(ip)
                    .copied()
                    .unwrap_or_default();
                ClientCounts {
                    ip: ip.clone(),
                    queries,
                    blocked: stats.client_blocked.get(ip).copied().unwrap_or_default(),
                    client_bytes: stats
                        .client_traffic
                        .get(ip)
                        .copied()
                        .unwrap_or_default()
                        .saturating_sub(upstream),
                    upstream_bytes: upstream,
                    cache_saved_bytes: stats
                        .client_saved_bytes
                        .get(ip)
                        .copied()
                        .unwrap_or_default(),
                }
            })
            .collect::<Vec<_>>();
        rows.sort_by(|a, b| b.queries.cmp(&a.queries).then_with(|| a.ip.cmp(&b.ip)));
        let total = rows.len();
        rows.truncate(limit);
        (total, rows)
    };
    let manual = config
        .client_names
        .lines()
        .filter_map(|l| {
            let (ip, name) = l.trim().split_once(char::is_whitespace)?;
            Some((ip.parse::<IpAddr>().ok()?, name.trim()))
        })
        .collect::<HashMap<_, _>>();
    let policies = ClientFilteringPolicies::from_config(&config)?;
    let access = ClientAccess::from_config(&config)?;
    let mut resolvers = None;
    let mut clients = Vec::with_capacity(rows.len());
    for r in rows {
        let ip: IpAddr =
            r.ip.parse()
                .map_err(|_| format!("数据库中的客户端地址无效：{}", r.ip))?;
        let (source, name) = if let Some(name) = manual.get(&ip) {
            ("manual", name.to_string())
        } else if config.anonymize_client_ip || is_network_base(ip) {
            (
                "anonymized",
                format!("{ip}/{}", if ip.is_ipv4() { 24 } else { 64 }),
            )
        } else {
            if resolvers.is_none() {
                resolvers = Some(PtrResolvers::from_config(&config)?);
            }
            let name = resolvers
                .as_ref()
                .and_then(|r| r.resolver(ip))
                .and_then(|addr| state.ptr_cache.lookup(ip, addr));
            name.map_or_else(|| ("ip", r.ip.clone()), |name| ("ptr", name))
        };
        let p = policies.decision(ip);
        clients.push(ClientInsightItem {
            client_ip: r.ip,
            display_name: name,
            name_source: source.into(),
            queries: r.queries,
            blocked: r.blocked,
            client_bytes: r.client_bytes.to_string(),
            upstream_bytes: r.upstream_bytes.to_string(),
            cache_saved_bytes: r.cache_saved_bytes.to_string(),
            policy_profile: p.profile.into(),
            policy_source: p.source.map(str::to_owned),
            policy_scheduled: p.scheduled,
            access_status: access.policy(ip).into(),
        });
    }
    Ok(ClientInsightsResponse {
        window_hours: if config.statistics_enabled { hours } else { 0 },
        total_clients,
        anonymized: config.anonymize_client_ip,
        clients,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recognizes_anonymized_ipv4_and_ipv6_networks() {
        for a in ["192.168.1.0", "fd00:1:2:3::"] {
            assert!(is_network_base(a.parse().unwrap()));
        }
        for a in ["192.168.1.1", "fd00:1:2:3::5", "::1"] {
            assert!(!is_network_base(a.parse().unwrap()));
        }
    }
    #[test]
    fn runtime_counts_preserve_precise_bytes_names_access_and_current_profile() {
        let dir = tempfile::tempdir().unwrap();
        let config = AppConfig {
            statistics_enabled: false,
            anonymize_client_ip: false,
            client_names: "192.168.1.5 客厅".into(),
            client_filtering_rules: "192.168.1.5 => bypass".into(),
            allowed_clients: "192.168.1.0/24".into(),
            ..Default::default()
        };
        let state = AppState::new(
            config,
            Arc::new(Database::open_in_memory().unwrap()),
            dir.path().into(),
            dir.path().into(),
        );
        {
            let mut stats = state.stats.lock().unwrap();
            stats.client_requests.insert("192.168.2.0".into(), 1);
            stats.client_requests.insert("192.168.1.5".into(), 40);
            stats.client_blocked.insert("192.168.1.5".into(), 3);
            stats
                .client_traffic
                .insert("192.168.1.5".into(), 9_007_199_254_741_013);
            stats.client_upstream_bytes.insert("192.168.1.5".into(), 20);
            stats.client_saved_bytes.insert("192.168.1.5".into(), 31);
        }
        let result = client_insights(
            &state,
            InsightsRequest {
                hours: None,
                limit: None,
            },
        )
        .unwrap();
        assert_eq!((result.window_hours, result.total_clients), (0, 2));
        let rows = serde_json::to_value(result.clients).unwrap();
        assert_eq!(rows[0]["client_bytes"], "9007199254740993");
        assert_eq!(rows[0]["upstream_bytes"], "20");
        assert_eq!(rows[0]["cache_saved_bytes"], "31");
        assert_eq!(rows[0]["display_name"], "客厅");
        assert_eq!(rows[0]["name_source"], "manual");
        assert_eq!(rows[0]["policy_profile"], "bypass");
        assert_eq!(rows[0]["access_status"], "allowed");
        assert_eq!(rows[1]["name_source"], "anonymized");
        assert_eq!(rows[1]["access_status"], "denied");
        let empty = client_insights(
            &state,
            InsightsRequest {
                hours: None,
                limit: Some(0),
            },
        )
        .unwrap();
        assert_eq!(empty.total_clients, 2);
        assert!(empty.clients.is_empty());
    }
}
