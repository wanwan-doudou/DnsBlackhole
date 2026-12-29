use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex, mpsc},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::config::AppConfig;

use super::cache::DnsCacheStatsSnapshot;
use super::rules::RuleSummary;
use super::security_events::SecurityEventMessage;

const TRAFFIC_BUCKET_WINDOW_MINUTES: u64 = 90 * 24 * 60;
pub(crate) const SECURITY_EVENT_CAPACITY: usize = 200;
const SECURITY_EVENT_AGGREGATE_SECONDS: u64 = 10;
/// 聚合时向前回看的最大条目数。
///
/// 只比对队尾时，多个客户端（或多种拒绝理由）交替触发就永远合并不上，
/// 持续扫描会把 200 条最近视图整个冲掉，挤掉真正该看见的拒绝与限速记录。
/// 回看窗口内的少量条目即可收敛这类交叉流量，代价是每条事件最多多比对 32 次。
const SECURITY_EVENT_AGGREGATE_LOOKBACK: usize = 32;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsStats {
    #[serde(skip)]
    pub(crate) anonymize_client_ip: bool,
    pub started_at: Option<u64>,
    #[serde(default)]
    pub dashboard_started_at: Option<u64>,
    #[serde(default)]
    pub dashboard_ended_at: Option<u64>,
    pub queries: u64,
    pub blocked: u64,
    pub forwarded: u64,
    pub failed: u64,
    pub access_denied_total: u64,
    pub rate_limited_total: u64,
    pub refused_any_total: u64,
    #[serde(default)]
    pub rebinding_blocked_total: u64,
    #[serde(default)]
    pub cname_cloaking_blocked_total: u64,
    pub dropped_udp_total: u64,
    #[serde(default)]
    pub invalid_query_total: u64,
    #[serde(default)]
    pub worker_queue_dropped_total: u64,
    #[serde(default)]
    pub persistence_queue_dropped_total: u64,
    #[serde(default)]
    pub upstream_task_queue_rejected_total: u64,
    #[serde(default)]
    pub tcp_connection_rejected_total: u64,
    #[serde(default)]
    pub cache_hits: u64,
    #[serde(default)]
    pub cache_misses: u64,
    /// 当前服务进程内存缓存的实时命中/未命中（独立于概览的时间窗口持久化统计）。
    #[serde(default)]
    pub runtime_cache_hits: u64,
    #[serde(default)]
    pub runtime_cache_misses: u64,
    #[serde(default)]
    pub cache_stale_hits: u64,
    #[serde(default)]
    pub cache_refresh_started: u64,
    #[serde(default)]
    pub cache_refresh_completed: u64,
    #[serde(default)]
    pub cache_refresh_failed: u64,
    #[serde(default)]
    pub cache_prefetch_started: u64,
    #[serde(default)]
    pub cache_prefetch_completed: u64,
    #[serde(default)]
    pub cache_prefetch_failed: u64,
    #[serde(default)]
    pub cache_insertions: u64,
    #[serde(default)]
    pub cache_evictions: u64,
    #[serde(default)]
    pub cache_entries: u64,
    #[serde(default)]
    pub cache_bytes: u64,
    pub security_events: VecDeque<SecurityEvent>,
    #[serde(skip)]
    pub(crate) security_event_sender: Option<mpsc::SyncSender<SecurityEventMessage>>,
    pub last_query: Option<String>,
    pub last_blocked: Option<String>,
    pub last_error: Option<String>,
    pub query_domains: HashMap<String, u64>,
    pub blocked_domains: HashMap<String, u64>,
    #[serde(default)]
    pub client_requests: HashMap<String, u64>,
    #[serde(default)]
    pub client_blocked: HashMap<String, u64>,
    #[serde(default)]
    pub blocklist_hits: HashMap<String, u64>,
    pub traffic: Vec<TrafficBucket>,
    /// 统计启用时按所选时段从数据库汇总，关闭持久化时统计本次运行。
    #[serde(default)]
    pub traffic_totals: TrafficTotals,
    #[serde(default)]
    pub domain_traffic: HashMap<String, u64>,
    #[serde(default)]
    pub client_traffic: HashMap<String, u64>,
    #[serde(skip)]
    pub(crate) client_upstream_bytes: HashMap<String, u64>,
    #[serde(skip)]
    pub(crate) client_saved_bytes: HashMap<String, u64>,
    pub upstream_requests: Vec<UpstreamRequestStat>,
    pub upstream_avg_latency: Vec<UpstreamLatencyStat>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventType {
    AccessDenied,
    RateLimited,
    /// 客户端请求在解析阶段被拒绝：报文畸形，或格式合法但本服务不支持（如非 QUERY opcode）
    InvalidQuery,
    /// Web 管理后台登录成功
    WebAuthLogin,
    /// Web 管理后台登录失败
    WebAuthFailed,
    /// Web 管理后台登录被限速锁定
    WebAuthLocked,
    /// Web 管理密码被设置、修改或重置
    WebAuthPasswordChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsTransport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub event_type: SecurityEventType,
    pub protocol: DnsTransport,
    pub client_ip: String,
    pub reason: String,
    pub first_seen_at: u64,
    pub last_seen_at: u64,
    pub count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficBucket {
    pub minute: u64,
    pub queries: u64,
    pub blocked: u64,
    /// 该时段实际搬运的 DNS 报文字节，不含缓存省下的那部分。
    #[serde(default)]
    pub bytes: u64,
}

/// DNS 报文字节量。统计的是 DNS 报文本身的长度，不含 TCP 长度前缀、
/// TLS 握手与 DoH 的 HTTP 头：那些封装开销在 reqwest / hickory 内部，取不到。
///
/// 只有真正过网的报文才计入——响应发送失败时不计下行，命中缓存时不计上游。
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct TrafficTotals {
    /// 客户端发来的查询报文
    #[serde(default)]
    pub client_bytes_in: u64,
    /// 成功回给客户端的响应报文
    #[serde(default)]
    pub client_bytes_out: u64,
    /// 发往上游的查询报文，含失败重试、fallback 与并行分支
    #[serde(default)]
    pub upstream_bytes_out: u64,
    /// 从上游收到的响应报文
    #[serde(default)]
    pub upstream_bytes_in: u64,
    /// 命中缓存因而没有发生的上游往返字节。用缓存里那份响应的真实大小计，
    /// 它本来就是从上游取回来的，不是凭系数估算。
    #[serde(default)]
    pub cache_saved_bytes: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpstreamRequestStat {
    pub upstream: String,
    pub requests: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpstreamLatencyStat {
    pub upstream: String,
    pub avg_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeStatus {
    pub running: bool,
    pub protection_paused: bool,
    pub protection_paused_until: Option<u64>,
    pub listen_addr: String,
    pub upstream_dns: String,
    pub summary: RuleSummary,
    pub stats: DnsStats,
    pub error: Option<String>,
    /// 本次响应中实际聚合成功的统计窗口（小时）；未请求统计或聚合失败时为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_stats_window_hours: Option<u32>,
    /// 本次响应的统计数据来源："persisted"（持久化日志聚合）或 "runtime"（运行期内存计数）；聚合失败时为 None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stats_source: Option<String>,
    /// 持久化查询日志/统计聚合失败时的独立错误信息，供前端避免将内存运行计数误标为所选窗口。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_stats_error: Option<String>,
}

pub fn empty_status(
    config: &AppConfig,
    running: bool,
    protection_paused_until: Option<u64>,
    summary: RuleSummary,
    stats: DnsStats,
    error: Option<String>,
) -> RuntimeStatus {
    let listen_addr = config
        .listen_socket_addrs()
        .map(|addrs| {
            addrs
                .into_iter()
                .map(|addr| addr.to_string())
                .collect::<Vec<_>>()
                .join(" / ")
        })
        .unwrap_or_else(|_| format!("{}:{}", config.listen_host, config.listen_port));

    RuntimeStatus {
        running,
        protection_paused: protection_paused_until.is_some(),
        protection_paused_until,
        listen_addr,
        upstream_dns: config.upstream_dns.clone(),
        summary,
        stats,
        error,
        log_stats_window_hours: None,
        stats_source: None,
        log_stats_error: None,
    }
}

pub(crate) fn reset_stats(stats: &Arc<Mutex<DnsStats>>, anonymize_client_ip: bool) {
    if let Ok(mut current) = stats.lock() {
        *current = DnsStats {
            anonymize_client_ip,
            started_at: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .ok()
                .map(|duration| duration.as_secs()),
            ..DnsStats::default()
        };
    }
}

const DOMAIN_LIMIT: usize = 4096;
const CLIENT_LIMIT: usize = 1024;
const BLOCKLIST_LIMIT: usize = 256;

fn add_rank(map: &mut HashMap<String, u64>, key: &str, amount: u64, limit: usize) {
    if let Some(count) = map.get_mut(key) {
        *count += amount;
    } else if map.len() < limit {
        map.insert(key.to_owned(), amount);
    }
}

impl DnsStats {
    pub(crate) fn clear_dashboard(&mut self) {
        self.queries = 0;
        self.blocked = 0;
        self.forwarded = 0;
        self.failed = 0;
        self.last_query = None;
        self.last_blocked = None;
        self.query_domains.clear();
        self.blocked_domains.clear();
        self.client_requests.clear();
        self.client_blocked.clear();
        self.blocklist_hits.clear();
        self.traffic.clear();
        self.traffic_totals = TrafficTotals::default();
        self.domain_traffic.clear();
        self.client_traffic.clear();
        self.client_upstream_bytes.clear();
        self.client_saved_bytes.clear();
        self.upstream_requests.clear();
        self.upstream_avg_latency.clear();
    }

    pub(crate) fn set_client_anonymization(&mut self, enabled: bool) {
        if enabled && !self.anonymize_client_ip {
            for ranks in [
                &mut self.client_requests,
                &mut self.client_blocked,
                &mut self.client_traffic,
                &mut self.client_upstream_bytes,
                &mut self.client_saved_bytes,
            ] {
                for (ip, count) in std::mem::take(ranks) {
                    *ranks.entry(crate::database::anonymize_ip(&ip)).or_default() += count;
                }
            }
        }
        self.anonymize_client_ip = enabled;
    }

    fn client_key(&self, ip: IpAddr) -> String {
        if self.anonymize_client_ip {
            crate::database::anonymized_client_ip(ip)
        } else {
            ip.to_string()
        }
    }

    pub(crate) fn add_packet_bytes(
        &mut self,
        traffic: TrafficTotals,
        origin: Option<(&str, IpAddr)>,
    ) {
        self.traffic_totals.client_bytes_in += traffic.client_bytes_in;
        self.traffic_totals.client_bytes_out += traffic.client_bytes_out;
        self.traffic_totals.upstream_bytes_out += traffic.upstream_bytes_out;
        self.traffic_totals.upstream_bytes_in += traffic.upstream_bytes_in;
        self.traffic_totals.cache_saved_bytes += traffic.cache_saved_bytes;
        let bytes = traffic.client_bytes_in
            + traffic.client_bytes_out
            + traffic.upstream_bytes_out
            + traffic.upstream_bytes_in;
        if let Some((domain, client)) = origin {
            let client = self.client_key(client);
            add_rank(&mut self.domain_traffic, domain, bytes, DOMAIN_LIMIT);
            add_rank(
                &mut self.client_upstream_bytes,
                &client,
                traffic.upstream_bytes_in + traffic.upstream_bytes_out,
                CLIENT_LIMIT,
            );
            add_rank(
                &mut self.client_saved_bytes,
                &client,
                traffic.cache_saved_bytes,
                CLIENT_LIMIT,
            );
            add_rank(&mut self.client_traffic, &client, bytes, CLIENT_LIMIT);
        }
        traffic_bucket(self).bytes += bytes;
    }
}

pub(crate) fn record_query(
    stats: &Arc<Mutex<DnsStats>>,
    domain: &str,
    client_ip: IpAddr,
    detailed_runtime_stats: bool,
) {
    if let Ok(mut current) = stats.lock() {
        current.queries += 1;
        current.last_query = Some(domain.to_string());
        if !detailed_runtime_stats {
            return;
        }
        add_rank(&mut current.query_domains, domain, 1, DOMAIN_LIMIT);
        let client = current.client_key(client_ip);
        add_rank(&mut current.client_requests, &client, 1, CLIENT_LIMIT);
        record_traffic(&mut current, false);
    }
}

pub(crate) fn record_blocked_query(
    stats: &Arc<Mutex<DnsStats>>,
    domain: &str,
    client_ip: IpAddr,
    rule_source: &str,
    detailed_runtime_stats: bool,
) {
    if let Ok(mut current) = stats.lock() {
        current.queries += 1;
        current.blocked += 1;
        current.last_query = Some(domain.to_string());
        current.last_blocked = Some(domain.to_string());
        if !detailed_runtime_stats {
            return;
        }
        add_rank(&mut current.query_domains, domain, 1, DOMAIN_LIMIT);
        add_rank(&mut current.blocked_domains, domain, 1, DOMAIN_LIMIT);
        let client = current.client_key(client_ip);
        add_rank(&mut current.client_requests, &client, 1, CLIENT_LIMIT);
        add_rank(&mut current.client_blocked, &client, 1, CLIENT_LIMIT);
        add_rank(&mut current.blocklist_hits, rule_source, 1, BLOCKLIST_LIMIT);
        record_traffic(&mut current, false);
        record_traffic(&mut current, true);
    }
}

#[cfg(test)]
pub(crate) fn record_blocked(
    stats: &Arc<Mutex<DnsStats>>,
    domain: &str,
    detailed_runtime_stats: bool,
) {
    if let Ok(mut current) = stats.lock() {
        current.blocked += 1;
        current.last_blocked = Some(domain.to_string());
        if detailed_runtime_stats {
            add_rank(&mut current.blocked_domains, domain, 1, DOMAIN_LIMIT);
            record_traffic(&mut current, true);
        }
    }
}

pub(crate) fn record_forwarded(stats: &Arc<Mutex<DnsStats>>, detailed_runtime_stats: bool) {
    if let Ok(mut current) = stats.lock() {
        // 成功转发说明上游链路已经恢复，不能继续把开机阶段的瞬态错误展示为当前故障。
        current.last_error = None;
        current.forwarded += 1;
        let _ = detailed_runtime_stats;
    }
}

pub(crate) fn record_error(stats: &Arc<Mutex<DnsStats>>, error: String) {
    if let Ok(mut current) = stats.lock() {
        current.failed += 1;
        current.last_error = Some(error);
    }
}

pub(crate) fn record_worker_queue_drop(stats: &Arc<Mutex<DnsStats>>, error: String) {
    if let Ok(mut current) = stats.lock() {
        current.failed += 1;
        current.worker_queue_dropped_total += 1;
        current.last_error = Some(error);
    }
}

pub(crate) fn record_persistence_queue_drop(stats: &Arc<Mutex<DnsStats>>, error: String) {
    if let Ok(mut current) = stats.lock() {
        // DNS 响应已经完成，持久化降级不能污染真实查询失败数。
        current.persistence_queue_dropped_total += 1;
        current.last_error = Some(error);
    }
}

pub(crate) fn record_upstream_task_queue_rejected(stats: &Arc<Mutex<DnsStats>>) {
    if let Ok(mut current) = stats.lock() {
        // 调用方仍会同步执行兜底，上游任务池拒绝本身不代表 DNS 查询失败。
        current.upstream_task_queue_rejected_total += 1;
    }
}

pub(crate) fn record_tcp_connection_rejected(stats: &Arc<Mutex<DnsStats>>, error: String) {
    if let Ok(mut current) = stats.lock() {
        current.failed += 1;
        current.tcp_connection_rejected_total += 1;
        current.last_error = Some(error);
    }
}

pub(crate) fn record_access_denied(
    stats: &Arc<Mutex<DnsStats>>,
    client_ip: IpAddr,
    protocol: DnsTransport,
    reason: String,
) {
    if let Ok(mut current) = stats.lock() {
        current.access_denied_total += 1;
        if protocol == DnsTransport::Udp {
            current.dropped_udp_total += 1;
        }
        record_security_event(
            &mut current,
            SecurityEventType::AccessDenied,
            protocol,
            client_ip,
            reason,
        );
    }
}

/// 客户端报文解析失败：这是远端请求不合规，不是本机故障。
///
/// 扫描器、老旧设备和异常实现在局域网里很常见，服务端拒绝它们本就是正确行为，
/// 所以既不计入 `failed`，也不写 `last_error`（写了会被界面弹成红色错误 toast）。
/// 诊断价值由安全事件承担：带客户端 IP、协议、拒绝原因与聚合计数，并落盘保存。
pub(crate) fn record_invalid_query(
    stats: &Arc<Mutex<DnsStats>>,
    client_ip: IpAddr,
    protocol: DnsTransport,
    reason: String,
) {
    if let Ok(mut current) = stats.lock() {
        current.invalid_query_total += 1;
        if protocol == DnsTransport::Udp {
            current.dropped_udp_total += 1;
        }
        record_security_event(
            &mut current,
            SecurityEventType::InvalidQuery,
            protocol,
            client_ip,
            reason,
        );
    }
}

pub(crate) fn record_rate_limited(
    stats: &Arc<Mutex<DnsStats>>,
    client_ip: IpAddr,
    protocol: DnsTransport,
    reason: String,
) {
    if let Ok(mut current) = stats.lock() {
        current.rate_limited_total += 1;
        if protocol == DnsTransport::Udp {
            current.dropped_udp_total += 1;
        }
        record_security_event(
            &mut current,
            SecurityEventType::RateLimited,
            protocol,
            client_ip,
            reason,
        );
    }
}

fn record_security_event(
    stats: &mut DnsStats,
    event_type: SecurityEventType,
    protocol: DnsTransport,
    client_ip: IpAddr,
    reason: String,
) {
    let event = append_security_event(stats, event_type, protocol, client_ip.to_string(), reason);
    persist_security_event(stats, event);
}

/// 把一条事件并入内存队列，返回本次要落盘的条目。
///
/// 返回值的 `first_seen_at` 是聚合分组的首次时间，`count` 由调用方按增量语义处理，
/// 这样内存队列与 `security_events` 表的聚合口径一致。DNS 侧走写入队列落盘，
/// Web 管理认证自己直接写库（登录事件在 DNS 停止时也必须留痕）。
pub(crate) fn append_security_event(
    stats: &mut DnsStats,
    event_type: SecurityEventType,
    protocol: DnsTransport,
    client_ip: String,
    reason: String,
) -> SecurityEvent {
    let now = current_second();
    if let Some(index) =
        find_aggregatable_event(stats, now, event_type, protocol, &client_ip, &reason)
    {
        // 队列按 last_seen_at 升序，命中后移到队尾才能保持「最近发生」的排序语义。
        // first_seen_at 原样保留，落库时仍会累加到同一条聚合行上。
        let mut event = stats
            .security_events
            .remove(index)
            .expect("命中的聚合条目应仍在队列中");
        event.last_seen_at = now;
        event.count = event.count.saturating_add(1);
        stats.security_events.push_back(event);
        return stats
            .security_events
            .back()
            .expect("合并后的事件应在队尾")
            .clone();
    }

    if stats.security_events.len() >= SECURITY_EVENT_CAPACITY {
        stats.security_events.pop_front();
    }
    stats.security_events.push_back(SecurityEvent {
        event_type,
        protocol,
        client_ip,
        reason,
        first_seen_at: now,
        last_seen_at: now,
        count: 1,
    });
    stats
        .security_events
        .back()
        .expect("新事件应已加入队列")
        .clone()
}

/// 在回看窗口内找可合并的同类事件，返回它在队列中的下标。
fn find_aggregatable_event(
    stats: &DnsStats,
    now: u64,
    event_type: SecurityEventType,
    protocol: DnsTransport,
    client_ip: &str,
    reason: &str,
) -> Option<usize> {
    let events = &stats.security_events;
    for offset in 1..=events.len().min(SECURITY_EVENT_AGGREGATE_LOOKBACK) {
        let index = events.len() - offset;
        let event = &events[index];
        // 队列按 last_seen_at 升序，遇到窗口外的条目说明更早的也都已超时。
        if now.saturating_sub(event.last_seen_at) > SECURITY_EVENT_AGGREGATE_SECONDS {
            break;
        }
        if event.event_type == event_type
            && event.protocol == protocol
            && event.client_ip == client_ip
            && event.reason == reason
        {
            return Some(index);
        }
    }
    None
}

fn persist_security_event(stats: &mut DnsStats, mut event: SecurityEvent) {
    // 每条消息只代表本次新增计数，不会重复累计已恢复的历史条目。
    event.count = 1;
    if let Some(sender) = &stats.security_event_sender
        && sender.send(SecurityEventMessage::Event(event)).is_err()
    {
        stats.persistence_queue_dropped_total += 1;
        stats.last_error = Some("安全事件写入队列已关闭".into());
    }
}

/// 启动时把落盘的历史安全事件放回内存队列，让界面重启后仍能看到既有记录。
/// 队列按 last_seen_at 升序排列，保持与运行期追加顺序一致。
pub(crate) fn restore_security_events(stats: &mut DnsStats, mut events: Vec<SecurityEvent>) {
    events.sort_by_key(|event| (event.last_seen_at, event.first_seen_at));
    if events.len() > SECURITY_EVENT_CAPACITY {
        events.drain(..events.len() - SECURITY_EVENT_CAPACITY);
    }
    stats.security_events = events.into();
}

pub(crate) fn record_refused_any(stats: &Arc<Mutex<DnsStats>>) {
    if let Ok(mut current) = stats.lock() {
        current.refused_any_total += 1;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseProtectionKind {
    Rebinding,
    CnameCloaking,
}

pub(crate) fn record_response_blocked(
    stats: &Arc<Mutex<DnsStats>>,
    domain: &str,
    client_ip: IpAddr,
    rule_source: &str,
    kind: ResponseProtectionKind,
    detailed_runtime_stats: bool,
) {
    if let Ok(mut current) = stats.lock() {
        match kind {
            ResponseProtectionKind::Rebinding => current.rebinding_blocked_total += 1,
            ResponseProtectionKind::CnameCloaking => current.cname_cloaking_blocked_total += 1,
        }
        if !detailed_runtime_stats {
            return;
        }

        current.blocked += 1;
        current.last_blocked = Some(domain.to_string());
        add_rank(&mut current.blocked_domains, domain, 1, DOMAIN_LIMIT);
        let client = current.client_key(client_ip);
        add_rank(&mut current.client_blocked, &client, 1, CLIENT_LIMIT);
        add_rank(&mut current.blocklist_hits, rule_source, 1, BLOCKLIST_LIMIT);
        record_traffic(&mut current, true);
    }
}

pub(crate) fn apply_cache_stats(stats: &mut DnsStats, cache: DnsCacheStatsSnapshot) {
    stats.cache_hits = cache.hits;
    stats.cache_misses = cache.misses;
    stats.runtime_cache_hits = cache.hits;
    stats.runtime_cache_misses = cache.misses;
    stats.cache_stale_hits = cache.stale_hits;
    stats.cache_refresh_started = cache.refresh_started;
    stats.cache_refresh_completed = cache.refresh_completed;
    stats.cache_refresh_failed = cache.refresh_failed;
    stats.cache_prefetch_started = cache.prefetch_started;
    stats.cache_prefetch_completed = cache.prefetch_completed;
    stats.cache_prefetch_failed = cache.prefetch_failed;
    stats.cache_insertions = cache.insertions;
    stats.cache_evictions = cache.evictions;
    stats.cache_entries = cache.entries;
    stats.cache_bytes = cache.bytes;
}

fn record_traffic(stats: &mut DnsStats, blocked: bool) {
    increment_traffic_bucket(traffic_bucket(stats), blocked);
}

fn traffic_bucket(stats: &mut DnsStats) -> &mut TrafficBucket {
    let minute = current_minute();

    if stats
        .traffic
        .last()
        .is_some_and(|bucket| bucket.minute == minute)
    {
        return stats.traffic.last_mut().unwrap();
    }
    if let Some(index) = stats
        .traffic
        .iter()
        .position(|bucket| bucket.minute == minute)
    {
        return &mut stats.traffic[index];
    }
    let oldest_minute = minute.saturating_sub(TRAFFIC_BUCKET_WINDOW_MINUTES);
    stats
        .traffic
        .retain(|bucket| bucket.minute >= oldest_minute);
    stats.traffic.push(TrafficBucket {
        minute,
        ..TrafficBucket::default()
    });

    stats
        .traffic
        .last_mut()
        .expect("traffic bucket should exist after push")
}

fn increment_traffic_bucket(bucket: &mut TrafficBucket, blocked: bool) {
    if blocked {
        bucket.blocked += 1;
    } else {
        bucket.queries += 1;
    }
}

fn current_minute() -> u64 {
    current_second() / 60
}

pub(crate) fn current_second() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv6Addr,
        sync::Barrier,
        thread,
        time::{Duration, Instant},
    };

    use super::*;

    #[test]
    fn runtime_rankings_remain_bounded_and_keep_counting_existing_keys() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        let traffic = TrafficTotals {
            client_bytes_in: 2,
            client_bytes_out: 3,
            upstream_bytes_out: 5,
            upstream_bytes_in: 7,
            cache_saved_bytes: 11,
        };
        let n = DOMAIN_LIMIT + 64;
        for i in (0..n).chain(std::iter::once(0)) {
            let domain = format!("d{i}.example");
            let client = IpAddr::from(std::net::Ipv4Addr::from(i as u32 + 1));
            let source = format!("list-{i}");
            record_blocked_query(&stats, &domain, client, &source, true);
            stats
                .lock()
                .unwrap()
                .add_packet_bytes(traffic, Some((&domain, client)));
        }
        let s = stats.lock().unwrap();
        for (map, limit, key, value) in [
            (&s.query_domains, 4096, "d0.example", 2),
            (&s.blocked_domains, 4096, "d0.example", 2),
            (&s.client_requests, 1024, "0.0.0.1", 2),
            (&s.client_blocked, 1024, "0.0.0.1", 2),
            (&s.domain_traffic, 4096, "d0.example", 34),
            (&s.client_traffic, 1024, "0.0.0.1", 34),
            (&s.blocklist_hits, 256, "list-0", 2),
        ] {
            assert_eq!(map.len(), limit);
            assert_eq!(map[key], value);
        }
        let count = (n + 1) as u64;
        assert_eq!((s.queries, s.blocked), (count, count));
        assert_eq!(s.traffic_totals.client_bytes_in, 2 * count);
        assert_eq!(s.traffic_totals.cache_saved_bytes, 11 * count);
        assert_eq!(s.traffic.iter().map(|b| b.bytes).sum::<u64>(), 17 * count);
    }

    #[test]
    fn runtime_client_rankings_use_persisted_ipv4_and_ipv6_masks() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        reset_stats(&stats, true);
        for raw in [
            "192.0.2.71",
            "192.0.2.84",
            "2001:db8:42:1::cade",
            "2001:db8:42:1::beef",
        ] {
            let ip = raw.parse().unwrap();
            record_query(&stats, "test.example", ip, true);
            record_response_blocked(
                &stats,
                "test.example",
                ip,
                "source",
                ResponseProtectionKind::Rebinding,
                true,
            );
            stats.lock().unwrap().add_packet_bytes(
                TrafficTotals {
                    client_bytes_in: 42,
                    ..Default::default()
                },
                Some(("test.example", ip)),
            );
        }
        let s = stats.lock().unwrap();
        for key in ["192.0.2.0", "2001:db8:42:1:0:0:0:0"] {
            assert_eq!(s.client_requests[key], 2);
            assert_eq!(s.client_blocked[key], 2);
            assert_eq!(s.client_traffic[key], 84);
        }
        assert_eq!(s.client_requests.len(), 2);
    }

    #[test]
    fn aggregates_consecutive_security_events_and_counts_udp_drops() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        let ip = "192.168.1.20".parse().unwrap();
        let reason = "客户端 192.168.1.20 不在允许列表中".to_string();

        record_access_denied(&stats, ip, DnsTransport::Udp, reason.clone());
        record_access_denied(&stats, ip, DnsTransport::Udp, reason);

        let current = stats.lock().unwrap();
        assert_eq!(current.access_denied_total, 2);
        assert_eq!(current.dropped_udp_total, 2);
        assert_eq!(current.security_events.len(), 1);
        assert_eq!(current.security_events[0].count, 2);
    }

    #[test]
    fn interleaved_clients_still_aggregate_within_the_lookback_window() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        let scanner = "192.168.1.40".parse().unwrap();
        let denied = "192.168.1.41".parse().unwrap();

        // 扫描器与被拒客户端交替触发：只比对队尾时每条都会新建，最近视图很快被冲掉。
        for _ in 0..50 {
            record_invalid_query(
                &stats,
                scanner,
                DnsTransport::Udp,
                "DNS 请求附加记录格式无效".into(),
            );
            record_access_denied(
                &stats,
                denied,
                DnsTransport::Udp,
                "客户端不在允许列表中".into(),
            );
        }

        let current = stats.lock().unwrap();
        assert_eq!(current.security_events.len(), 2);
        assert!(
            current
                .security_events
                .iter()
                .all(|event| event.count == 50),
            "同类事件应合并成一条并累加次数"
        );
        // 合并后仍按 last_seen_at 升序，界面倒序展示才不会把新事件排到旧事件下面。
        assert_eq!(
            current.security_events.back().unwrap().event_type,
            SecurityEventType::AccessDenied
        );
    }

    #[test]
    fn aggregation_lookback_is_bounded_and_keeps_distinct_events() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        // 回看窗口之外的同类事件不再合并，保证热路径比对次数有上限。
        for index in 0..=SECURITY_EVENT_AGGREGATE_LOOKBACK {
            record_invalid_query(
                &stats,
                IpAddr::V6(Ipv6Addr::from(index as u128)),
                DnsTransport::Udp,
                "DNS 请求包含未解析的尾部数据".into(),
            );
        }
        record_invalid_query(
            &stats,
            IpAddr::V6(Ipv6Addr::from(0_u128)),
            DnsTransport::Udp,
            "DNS 请求包含未解析的尾部数据".into(),
        );

        let current = stats.lock().unwrap();
        assert_eq!(
            current.security_events.len(),
            SECURITY_EVENT_AGGREGATE_LOOKBACK + 2
        );
        assert_eq!(
            current.invalid_query_total as usize,
            SECURITY_EVENT_AGGREGATE_LOOKBACK + 2
        );
    }

    #[test]
    fn bounds_security_event_history() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        for index in 0..=SECURITY_EVENT_CAPACITY {
            let ip = IpAddr::V6(Ipv6Addr::from(index as u128));
            record_rate_limited(
                &stats,
                ip,
                DnsTransport::Tcp,
                format!("客户端 {ip} 触发限速"),
            );
        }

        let current = stats.lock().unwrap();
        assert_eq!(current.security_events.len(), SECURITY_EVENT_CAPACITY);
        assert_eq!(
            current.rate_limited_total,
            (SECURITY_EVENT_CAPACITY + 1) as u64
        );
    }

    #[test]
    fn successful_forward_clears_stale_runtime_error() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        record_error(&stats, "网络暂不可用".to_string());
        record_forwarded(&stats, false);

        let current = stats.lock().unwrap();
        assert_eq!(current.failed, 1);
        assert!(current.last_error.is_none());
    }

    #[test]
    fn persistence_drop_does_not_count_as_dns_query_failure() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        record_persistence_queue_drop(&stats, "持久化队列已满".to_string());

        let current = stats.lock().unwrap();
        assert_eq!(current.failed, 0);
        assert_eq!(current.persistence_queue_dropped_total, 1);
        assert_eq!(current.last_error.as_deref(), Some("持久化队列已满"));
    }

    #[test]
    fn invalid_client_query_is_audited_without_runtime_error() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        let ip = "192.168.1.30".parse().unwrap();
        let reason = "DNS 请求附加记录格式无效".to_string();

        record_error(&stats, "网络暂不可用".to_string());
        record_forwarded(&stats, false);
        record_invalid_query(&stats, ip, DnsTransport::Udp, reason.clone());
        record_invalid_query(&stats, ip, DnsTransport::Udp, reason.clone());

        let current = stats.lock().unwrap();
        assert_eq!(current.invalid_query_total, 2);
        assert_eq!(current.dropped_udp_total, 2);
        // 客户端不合规不是本机故障：既不计入失败数，也不会被界面弹成错误提示。
        assert_eq!(current.failed, 1);
        assert!(current.last_error.is_none());
        assert_eq!(current.access_denied_total, 0);
        assert_eq!(current.security_events.len(), 1);
        assert_eq!(
            current.security_events[0].event_type,
            SecurityEventType::InvalidQuery
        );
        assert_eq!(current.security_events[0].reason, reason);
        assert_eq!(current.security_events[0].count, 2);
    }

    #[test]
    fn invalid_tcp_query_is_not_counted_as_udp_drop() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        record_invalid_query(
            &stats,
            "192.168.1.31".parse().unwrap(),
            DnsTransport::Tcp,
            "DNS 请求包含未解析的尾部数据".into(),
        );

        let current = stats.lock().unwrap();
        assert_eq!(current.invalid_query_total, 1);
        assert_eq!(current.dropped_udp_total, 0);
    }

    #[test]
    fn upstream_task_rejection_is_diagnostic_not_query_failure() {
        let stats = Arc::new(Mutex::new(DnsStats::default()));
        record_upstream_task_queue_rejected(&stats);

        let current = stats.lock().unwrap();
        assert_eq!(current.failed, 0);
        assert_eq!(current.upstream_task_queue_rejected_total, 1);
        assert!(current.last_error.is_none());
    }

    #[test]
    #[ignore = "性能测试：比较统计共享锁的单线程与并发吞吐"]
    fn measures_stats_mutex_contention() {
        const TOTAL_OPERATIONS: usize = 640_000;
        let run = |thread_count: usize| {
            let stats = Arc::new(Mutex::new(DnsStats::default()));
            let barrier = Arc::new(Barrier::new(thread_count + 1));
            let operations_per_thread = TOTAL_OPERATIONS.div_ceil(thread_count);
            let actual_operations = operations_per_thread * thread_count;
            let handles = (0..thread_count)
                .map(|index| {
                    let stats = Arc::clone(&stats);
                    let barrier = Arc::clone(&barrier);
                    thread::spawn(move || {
                        let client = IpAddr::V6(Ipv6Addr::from(index as u128 + 1));
                        barrier.wait();
                        for _ in 0..operations_per_thread {
                            record_query(&stats, "contention.example", client, false);
                        }
                    })
                })
                .collect::<Vec<_>>();
            let started = Instant::now();
            barrier.wait();
            for handle in handles {
                handle.join().expect("stats worker should finish");
            }
            let elapsed = started.elapsed();
            assert_eq!(stats.lock().unwrap().queries as usize, actual_operations);
            (actual_operations, elapsed)
        };

        let (single_operations, single_elapsed) = run(1);
        let parallelism = thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(4)
            .clamp(2, 32);
        let (parallel_operations, parallel_elapsed) = run(parallelism);
        let throughput =
            |operations: usize, elapsed: Duration| operations as f64 / elapsed.as_secs_f64();
        let single_throughput = throughput(single_operations, single_elapsed);
        let parallel_throughput = throughput(parallel_operations, parallel_elapsed);
        eprintln!(
            "stats mutex: single {single_throughput:.0} ops/s, {parallelism} threads {parallel_throughput:.0} ops/s, ratio {:.2}",
            parallel_throughput / single_throughput
        );
    }
}
