#![cfg_attr(
    all(
        feature = "desktop",
        not(feature = "system-service"),
        any(target_os = "linux", target_os = "macos")
    ),
    allow(dead_code)
)]

mod maintenance;
mod query_logs;
mod schema;
mod statistics;
use maintenance::wal_path_for_database;
#[cfg(test)]
use maintenance::*;
use query_logs::stored_client_ip;
use schema::*;
use statistics::*;
use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        Mutex, RwLock,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OpenFlags, OptionalExtension, Row, named_params, params};
use serde::{Deserialize, Serialize};
#[cfg(all(feature = "desktop", not(any(target_os = "macos", windows))))]
use tauri::AppHandle;

use crate::{
    config::{self, AppConfig, MAX_STATISTICS_RETENTION_HOURS},
    dns::{
        DnsResponseAnswer, DnsResponseSummary, DnsTransport, SecurityEvent, SecurityEventType,
        TrafficBucket, TrafficTotals, UpstreamLatencyStat, UpstreamRequestStat,
    },
};

mod rankings;
pub(crate) use rankings::ClientCounts;

use rankings::{
    blocklist_hit_counts, grouped_client_stats, grouped_domain_stats, traffic_buckets,
    upstream_avg_latency, upstream_request_counts,
};

const UPSERT_SECURITY_EVENT_SQL: &str = "
    INSERT INTO security_events
        (event_type, protocol, client_ip, reason, first_seen_at, last_seen_at, count)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
    ON CONFLICT(event_type, protocol, client_ip, reason, first_seen_at)
    DO UPDATE SET
        last_seen_at = max(last_seen_at, excluded.last_seen_at),
        count = count + excluded.count
";

const INSERT_QUERY_LOG_SQL: &str = "
    INSERT INTO query_logs
        (
            timestamp,
            domain,
            client_ip,
            blocked,
            forwarded,
            failed,
            upstream_server,
            upstream_duration_ms,
            processing_duration_ms,
            error,
            matched_rule,
            rule_source,
            rule_type,
            important_overrode,
            allowlist_rule,
            query_type,
            query_class,
            transport,
            response_source,
            response_code,
            response_answer_count,
            response_answers,
            response_truncated
        )
     VALUES (
        ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12,
        ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23
     )";

const UPSERT_HOURLY_STAT_SQL: &str = "
    INSERT INTO statistics_hourly
        (
            hour,
            dimension,
            value,
            queries,
            blocked,
            forwarded,
            failed,
            requests,
            latency_total_ms,
            latency_samples,
            client_bytes_in,
            client_bytes_out,
            upstream_bytes_out,
            upstream_bytes_in,
            cache_saved_bytes,
            cache_hits,
            cache_misses
        )
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)
    ON CONFLICT(hour, dimension, value) DO UPDATE SET
        queries = queries + excluded.queries,
        blocked = blocked + excluded.blocked,
        forwarded = forwarded + excluded.forwarded,
        failed = failed + excluded.failed,
        requests = requests + excluded.requests,
        latency_total_ms = latency_total_ms + excluded.latency_total_ms,
        latency_samples = latency_samples + excluded.latency_samples,
        client_bytes_in = client_bytes_in + excluded.client_bytes_in,
        client_bytes_out = client_bytes_out + excluded.client_bytes_out,
        upstream_bytes_out = upstream_bytes_out + excluded.upstream_bytes_out,
        upstream_bytes_in = upstream_bytes_in + excluded.upstream_bytes_in,
        cache_saved_bytes = cache_saved_bytes + excluded.cache_saved_bytes,
        cache_hits = cache_hits + excluded.cache_hits,
        cache_misses = cache_misses + excluded.cache_misses";
const UPSERT_LIFETIME_STAT_SQL: &str = "
    INSERT INTO dashboard_summary_stats
        (
            scope,
            dimension,
            value,
            queries,
            blocked,
            forwarded,
            failed,
            requests,
            latency_total_ms,
            latency_samples,
            client_bytes_in,
            client_bytes_out,
            upstream_bytes_out,
            upstream_bytes_in,
            cache_saved_bytes,
            cache_hits,
            cache_misses,
            first_seen_at,
            last_seen_at
        )
    VALUES ('all', ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17)
    ON CONFLICT(scope, dimension, value) DO UPDATE SET
        queries = queries + excluded.queries,
        blocked = blocked + excluded.blocked,
        forwarded = forwarded + excluded.forwarded,
        failed = failed + excluded.failed,
        requests = requests + excluded.requests,
        latency_total_ms = latency_total_ms + excluded.latency_total_ms,
        latency_samples = latency_samples + excluded.latency_samples,
        client_bytes_in = client_bytes_in + excluded.client_bytes_in,
        client_bytes_out = client_bytes_out + excluded.client_bytes_out,
        upstream_bytes_out = upstream_bytes_out + excluded.upstream_bytes_out,
        upstream_bytes_in = upstream_bytes_in + excluded.upstream_bytes_in,
        cache_saved_bytes = cache_saved_bytes + excluded.cache_saved_bytes,
        cache_hits = cache_hits + excluded.cache_hits,
        cache_misses = cache_misses + excluded.cache_misses,
        first_seen_at = MIN(first_seen_at, excluded.first_seen_at),
        last_seen_at = MAX(last_seen_at, excluded.last_seen_at)";
const READ_CONNECTION_POOL_SIZE: usize = 4;
const DATABASE_BUSY_TIMEOUT: Duration = Duration::from_secs(2);
const WAL_MAINTENANCE_INTERVAL_SECONDS: u64 = 5 * 60;
const WAL_MAINTENANCE_RETRY_SECONDS: u64 = 15;
const WAL_TRUNCATE_THRESHOLD_BYTES: u64 = 32 * 1024 * 1024;
const WAL_JOURNAL_SIZE_LIMIT_BYTES: u64 = 16 * 1024 * 1024;
const HOURLY_STATISTICS_INITIALIZED_KEY: &str = "hourly_statistics_initialized_v1";
const LIFETIME_STATISTICS_INITIALIZED_KEY: &str = "lifetime_statistics_initialized_v1";
const CLIENT_BLOCKED_STATISTICS_INITIALIZED_KEY: &str = "client_blocked_statistics_v1";
const QUERY_LOG_SEARCH_INITIALIZED_KEY: &str = "query_log_search_initialized_v1";
const BLOCKLIST_SOURCE_ID_KEY: &str = "blocklist_source_id_v1";
/// 结构迁移把旧页留在 freelist 时打上此标记，启动流程随后显式压缩一次。
/// 压缩成功才清除，压缩失败或中途退出都会在下次启动重试。
const PENDING_COMPACTION_KEY: &str = "pending_storage_compaction_v1";
const TRAFFIC_RETENTION_HOURS: u64 = 30 * 24;
// 定时清理后按需压缩的双阈值：空闲页绝对量和占比都超过才值得整库重写，
// 避免稳态下为极小收益频繁 VACUUM。
const VACUUM_FREELIST_MIN_BYTES: u64 = 32 * 1024 * 1024;
const VACUUM_FREELIST_MIN_RATIO: f64 = 0.25;
type DomainStatsResult = (
    HashMap<String, u64>,
    HashMap<String, u64>,
    HashMap<String, u64>,
);
type ClientStatsResult = (
    HashMap<String, u64>,
    HashMap<String, u64>,
    HashMap<String, u64>,
);
#[derive(Debug, Clone, Copy, Default)]
struct DashboardTotals {
    queries: u64,
    blocked: u64,
    forwarded: u64,
    failed: u64,
    traffic: TrafficTotals,
    cache_hits: u64,
    cache_misses: u64,
    started_at: Option<u64>,
    ended_at: Option<u64>,
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct HourlyStatKey {
    hour: u64,
    dimension: &'static str,
    value: String,
}

#[derive(Debug, Clone, Default)]
struct StatDelta {
    queries: u64,
    blocked: u64,
    forwarded: u64,
    failed: u64,
    requests: u64,
    latency_total_ms: u64,
    latency_samples: u64,
    cache_hits: u64,
    cache_misses: u64,
    traffic: TrafficTotals,
}

/// 写入线程在内存中跨多个日志批次合并统计增量，按秒级间隔统一 upsert，
/// 避免高频微事务反复修改 `statistics_hourly` 与 `dashboard_summary_stats` 的二级索引页。
#[derive(Debug, Default)]
pub(crate) struct PendingStatisticsBatch {
    deltas: HashMap<HourlyStatKey, StatDelta>,
    observed_at: u64,
}

impl PendingStatisticsBatch {
    pub(crate) fn accumulate(&mut self, entries: &[QueryPersistenceEntry], timestamp: u64) {
        let had_any = accumulate_hourly_stats(&mut self.deltas, entries, timestamp);
        if had_any {
            self.observed_at = self.observed_at.max(timestamp);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.deltas.is_empty()
    }

    pub(crate) fn key_count(&self) -> usize {
        self.deltas.len()
    }

    pub(crate) fn clear(&mut self) {
        self.deltas.clear();
        self.observed_at = 0;
    }
}

/// Web 管理密码凭据。密码只以 Argon2id 的 PHC 字符串形式存在，不保留明文。
#[cfg(any(all(feature = "web-admin", target_os = "linux"), test))]
#[derive(Debug, Clone)]
pub struct WebAdminCredential {
    pub password_hash: String,
    pub updated_at: u64,
}

pub struct Database {
    conn: Mutex<Connection>,
    // 文件数据库按次打开只读连接并在查询结束后关闭，避免 24×7 运行时
    // 长驻连接意外保留 WAL 快照。读写门闩让 VACUUM/TRUNCATE 能等待内部查询退出。
    read_path: Option<PathBuf>,
    read_gate: RwLock<()>,
    wal_path: Option<PathBuf>,
    last_wal_maintenance_at: AtomicU64,
    statistics_retention_hours: AtomicU32,
}

enum DatabaseReadGuard<'a> {
    Main(std::sync::MutexGuard<'a, Connection>),
    File {
        connection: Connection,
        _gate: std::sync::RwLockReadGuard<'a, ()>,
    },
}

impl std::ops::Deref for DatabaseReadGuard<'_> {
    type Target = Connection;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Main(connection) => connection,
            Self::File { connection, .. } => connection,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WalCheckpointResult {
    busy: i64,
    log_frames: i64,
    checkpointed_frames: i64,
}

impl WalCheckpointResult {
    fn completed(self) -> bool {
        self.busy == 0
    }
}

/// 本条查询经过内存缓存查找时的真实结果；只累计到统计表，不逐条落盘。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CacheLookupOutcome {
    #[default]
    NotChecked,
    Hit,
    Miss,
}

#[derive(Debug, Clone)]
pub struct QueryLogEntry {
    pub domain: String,
    pub query_type: u16,
    pub query_class: u16,
    pub transport: String,
    pub response_source: String,
    pub response: Option<DnsResponseSummary>,
    pub client_ip: Option<String>,
    pub blocked: bool,
    pub forwarded: bool,
    pub failed: bool,
    pub upstream_server: Option<String>,
    pub upstream_duration_ms: Option<u64>,
    pub processing_duration_ms: f64,
    pub error: Option<String>,
    pub matched_rule: Option<String>,
    pub rule_source: Option<String>,
    pub rule_type: Option<String>,
    pub important_overrode: bool,
    pub allowlist_rule: Option<String>,
    /// 这条查询搬运的 DNS 报文字节。只累计到统计表，不逐条写进查询日志。
    pub traffic: TrafficTotals,
    /// 本条查询的缓存查找结果，与 `DnsCacheStore::lookup` 统计口径一致。
    pub cache_outcome: CacheLookupOutcome,
}

impl QueryLogEntry {
    /// 后台缓存刷新的流量载体。这类请求由本机发起、没有客户端，除字节外一律留空，
    /// 配合 `QueryPersistenceEntry::traffic_only` 只累加流量、不计查询数。
    pub fn background_traffic(traffic: TrafficTotals) -> Self {
        Self {
            domain: String::new(),
            query_type: 0,
            query_class: 0,
            transport: String::new(),
            response_source: "cache_refresh".to_string(),
            response: None,
            client_ip: None,
            blocked: false,
            forwarded: false,
            failed: false,
            upstream_server: None,
            upstream_duration_ms: None,
            processing_duration_ms: 0.0,
            error: None,
            matched_rule: None,
            rule_source: None,
            rule_type: None,
            important_overrode: false,
            allowlist_rule: None,
            traffic,
            cache_outcome: CacheLookupOutcome::NotChecked,
        }
    }
}

#[derive(Debug, Clone)]
pub struct QueryPersistenceEntry {
    pub entry: QueryLogEntry,
    pub anonymize_client_ip: bool,
    pub persist_log: bool,
    pub persist_statistics: bool,
    /// 后台缓存刷新产生的上游流量没有对应的客户端查询。它只累加字节，
    /// 不计入查询数、拦截数和各维度排行，否则用户没发起的请求会虚增统计。
    pub traffic_only: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogRecord {
    pub id: i64,
    pub timestamp: u64,
    pub domain: String,
    pub query_type: Option<u16>,
    pub query_class: Option<u16>,
    pub transport: Option<String>,
    pub response_source: Option<String>,
    pub response: Option<DnsResponseSummary>,
    pub client_ip: Option<String>,
    pub blocked: bool,
    pub forwarded: bool,
    pub failed: bool,
    pub upstream_server: Option<String>,
    pub upstream_duration_ms: Option<u64>,
    pub processing_duration_ms: Option<f64>,
    pub error: Option<String>,
    pub matched_rule: Option<String>,
    pub rule_source: Option<String>,
    pub rule_type: Option<String>,
    pub important_overrode: bool,
    pub allowlist_rule: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryLogPage {
    pub records: Vec<QueryLogRecord>,
    pub total: u64,
    pub page: u32,
    pub page_size: u32,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct QueryLogQuery<'a> {
    pub retention_hours: u32,
    pub hours: Option<u32>,
    pub filter: &'a str,
    pub search: &'a str,
    pub domain: Option<&'a str>,
    pub source: &'a str,
    pub query_type: &'a str,
    pub sort: &'a str,
    pub cursor: Option<&'a str>,
    pub page: u32,
    pub page_size: u32,
}

#[derive(Debug, Clone, Default)]
pub struct LogStats {
    pub queries: u64,
    pub blocked: u64,
    pub forwarded: u64,
    pub failed: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub query_domains: HashMap<String, u64>,
    pub blocked_domains: HashMap<String, u64>,
    pub client_requests: HashMap<String, u64>,
    pub client_blocked: HashMap<String, u64>,
    pub blocklist_hits: HashMap<String, u64>,
    pub traffic: Vec<TrafficBucket>,
    pub traffic_totals: TrafficTotals,
    pub domain_traffic: HashMap<String, u64>,
    pub client_traffic: HashMap<String, u64>,
    pub upstream_requests: Vec<UpstreamRequestStat>,
    pub upstream_avg_latency: Vec<UpstreamLatencyStat>,
    pub dashboard_started_at: Option<u64>,
    pub dashboard_ended_at: Option<u64>,
}

impl Database {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let total_started = Instant::now();
        let path = crate::storage::database_path(data_dir);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("创建数据库目录失败：{e}"))?;
        }
        let connection_started = Instant::now();
        let conn = Connection::open(&path).map_err(|e| format!("打开数据库失败：{e}"))?;
        crate::performance::log_service("数据库启动", "主连接打开", connection_started);
        let schema_started = Instant::now();
        let mut database = Self::from_connection(conn)?;
        database.read_path = Some(path.clone());
        database.wal_path = Some(wal_path_for_database(&path));
        database.truncate_oversized_wal_at_startup();
        crate::performance::log_service("数据库启动", "连接配置与结构检查", schema_started);
        database.compact_if_migration_pending();
        crate::performance::log_service("数据库启动", "总计", total_started);
        Ok(database)
    }

    /// 结构迁移留下的空闲页占比通常达不到自动压缩门槛，这里按标记显式压缩一次。
    /// 失败时保留标记，交给下次启动重试；压缩本身不影响数据可用性，故不向上报错。
    fn compact_if_migration_pending(&self) {
        let pending = self
            .lock()
            .ok()
            .and_then(|conn| {
                database_meta_key_exists(&conn, PENDING_COMPACTION_KEY, "检查待压缩标记").ok()
            })
            .unwrap_or(false);
        if !pending {
            return;
        }

        let compact_started = Instant::now();
        if let Err(error) = self.vacuum() {
            eprintln!("迁移后压缩数据库失败，将在下次启动重试：{error}");
            return;
        }
        if let Ok(conn) = self.lock()
            && let Err(error) = conn.execute(
                "DELETE FROM database_meta WHERE key = ?1",
                params![PENDING_COMPACTION_KEY],
            )
        {
            eprintln!("清除待压缩标记失败：{error}");
        }
        crate::performance::log_service("数据库启动", "迁移后压缩", compact_started);
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory().map_err(|e| format!("打开内存数据库失败：{e}"))?;
        Self::from_connection(conn)
    }

    fn from_connection(conn: Connection) -> Result<Self, String> {
        conn.busy_timeout(DATABASE_BUSY_TIMEOUT)
            .map_err(|e| format!("设置数据库等待超时失败：{e}"))?;
        configure_connection(&conn)?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Mutex::new(conn),
            read_path: None,
            read_gate: RwLock::new(()),
            wal_path: None,
            last_wal_maintenance_at: AtomicU64::new(unix_now()),
            // 配置会在服务开始接收请求前载入；先按永久模式初始化，兼容单元测试及
            // 没有旧配置的新数据库。
            statistics_retention_hours: AtomicU32::new(0),
        })
    }

    #[cfg(all(feature = "desktop", not(any(target_os = "macos", windows))))]
    pub fn load_or_migrate_config(&self, app: &AppHandle) -> Result<AppConfig, String> {
        if let Some(config) = self.load_config()? {
            return Ok(config);
        }

        let config = config::load(app)?;
        self.save_config(&config)?;
        Ok(config)
    }

    pub fn load_or_default_config(&self) -> Result<AppConfig, String> {
        if let Some(config) = self.load_config()? {
            return Ok(config);
        }

        let config = AppConfig::default();
        self.save_config(&config)?;
        Ok(config)
    }

    pub fn load_config(&self) -> Result<Option<AppConfig>, String> {
        let conn = self.lock()?;
        let raw = conn
            .query_row("SELECT value FROM app_config WHERE id = 1", [], |row| {
                row.get::<_, String>(0)
            })
            .optional()
            .map_err(|e| format!("读取数据库配置失败：{e}"))?;

        let config = raw
            .map(|value| {
                let mut config: AppConfig = config::decode_config(&value)
                    .map_err(|e| format!("解析数据库配置失败：{e}"))?;
                config::migrate_config(&mut config, None)?;
                config.validate()?;
                Ok::<AppConfig, String>(config)
            })
            .transpose()?;
        if let Some(config) = config.as_ref() {
            self.statistics_retention_hours
                .store(config.statistics_retention_hours, Ordering::Relaxed);
        }
        Ok(config)
    }

    pub fn save_config(&self, config: &AppConfig) -> Result<(), String> {
        config.validate()?;
        let raw = serde_json::to_string_pretty(config).map_err(|e| e.to_string())?;
        let now = u64_to_db_i64(unix_now(), "配置更新时间")?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("创建配置保存事务失败：{e}"))?;
        check_stored_config_version(&tx)?;
        let previous_statistics_retention = self.statistics_retention_hours.load(Ordering::Relaxed);
        if config.statistics_retention_hours == 0 && previous_statistics_retention != 0 {
            let since_hour =
                unix_now().saturating_sub(u64::from(previous_statistics_retention) * 3600) / 3600;
            rebuild_lifetime_statistics(&tx, Some(u64_to_db_i64(since_hour, "永久统计切换小时")?))?;
        }
        tx.execute(
            "INSERT INTO app_config (id, value, updated_at)
             VALUES (1, ?1, ?2)
             ON CONFLICT(id) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![raw, now],
        )
        .map_err(|e| format!("保存数据库配置失败：{e}"))?;
        tx.commit()
            .map_err(|e| format!("提交配置保存事务失败：{e}"))?;
        self.statistics_retention_hours
            .store(config.statistics_retention_hours, Ordering::Relaxed);
        Ok(())
    }

    /// 读取 Web 管理密码凭据。`None` 表示尚未设置密码。
    #[cfg(any(all(feature = "web-admin", target_os = "linux"), test))]
    pub fn web_admin_credential(&self) -> Result<Option<WebAdminCredential>, String> {
        self.lock()?
            .query_row(
                "SELECT password_hash, updated_at FROM web_admin_credential WHERE id = 1",
                [],
                |row| {
                    Ok(WebAdminCredential {
                        password_hash: row.get(0)?,
                        updated_at: read_u64(row, 1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| format!("读取 Web 管理凭据失败：{e}"))
    }

    /// 仅在尚未设置时创建 Web 管理密码凭据。
    ///
    /// 首次设置接口可能被多个浏览器同时请求，必须由数据库唯一键决定唯一胜者，
    /// 不能依赖“先查再写”。返回 `None` 表示已有凭据，本次没有覆盖。
    #[cfg(any(all(feature = "web-admin", target_os = "linux"), test))]
    pub fn create_web_admin_credential(&self, password_hash: &str) -> Result<Option<u64>, String> {
        let now = unix_now();
        let stored = u64_to_db_i64(now, "Web 管理凭据更新时间")?;
        let inserted = self
            .lock()?
            .execute(
                "INSERT INTO web_admin_credential (id, password_hash, updated_at)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO NOTHING",
                params![password_hash, stored],
            )
            .map_err(|e| format!("创建 Web 管理凭据失败：{e}"))?;
        Ok((inserted > 0).then_some(now))
    }

    /// 写入 Web 管理密码哈希（PHC 字符串），返回写入时间。
    #[cfg(any(all(feature = "web-admin", target_os = "linux"), test))]
    pub fn save_web_admin_credential(&self, password_hash: &str) -> Result<u64, String> {
        let now = unix_now();
        let stored = u64_to_db_i64(now, "Web 管理凭据更新时间")?;
        self.lock()?
            .execute(
                "INSERT INTO web_admin_credential (id, password_hash, updated_at)
                 VALUES (1, ?1, ?2)
                 ON CONFLICT(id) DO UPDATE SET
                     password_hash = excluded.password_hash,
                     updated_at = excluded.updated_at",
                params![password_hash, stored],
            )
            .map_err(|e| format!("保存 Web 管理凭据失败：{e}"))?;
        Ok(now)
    }

    /// 清除 Web 管理密码凭据，返回是否确实删掉了一条记录。
    #[cfg(any(all(feature = "web-admin", target_os = "linux"), test))]
    pub fn clear_web_admin_credential(&self) -> Result<bool, String> {
        let removed = self
            .lock()?
            .execute("DELETE FROM web_admin_credential WHERE id = 1", [])
            .map_err(|e| format!("清除 Web 管理凭据失败：{e}"))?;
        Ok(removed > 0)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn.lock().map_err(|_| "数据库连接已损坏".into())
    }

    fn lock_read(&self) -> Result<DatabaseReadGuard<'_>, String> {
        if let Some(path) = self.read_path.as_ref() {
            let gate = self
                .read_gate
                .read()
                .map_err(|_| "数据库读取门闩已损坏".to_string())?;
            let connection = open_read_connection(path)?;
            return Ok(DatabaseReadGuard::File {
                connection,
                _gate: gate,
            });
        }
        self.lock().map(DatabaseReadGuard::Main)
    }
}

fn open_read_connection(path: &std::path::Path) -> Result<Connection, String> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("打开数据库只读连接失败：{e}"))?;
    conn.busy_timeout(DATABASE_BUSY_TIMEOUT)
        .map_err(|e| format!("设置数据库只读等待超时失败：{e}"))?;
    conn.execute_batch(
        "
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -8192;
        ",
    )
    .map_err(|e| format!("配置数据库只读连接失败：{e}"))?;
    Ok(conn)
}

fn log_database_warning(message: &str) {
    eprintln!("{message}");
    #[cfg(windows)]
    crate::privileged_bridge::write_windows_service_performance_log(message);
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

fn bool_to_i64(value: bool) -> i64 {
    if value { 1 } else { 0 }
}

fn security_event_type_to_db(value: SecurityEventType) -> &'static str {
    match value {
        SecurityEventType::AccessDenied => "access_denied",
        SecurityEventType::RateLimited => "rate_limited",
        SecurityEventType::InvalidQuery => "invalid_query",
        SecurityEventType::WebAuthLogin => "web_auth_login",
        SecurityEventType::WebAuthFailed => "web_auth_failed",
        SecurityEventType::WebAuthLocked => "web_auth_locked",
        SecurityEventType::WebAuthPasswordChanged => "web_auth_password_changed",
    }
}

fn security_event_type_from_db(value: &str) -> SecurityEventType {
    match value {
        "rate_limited" => SecurityEventType::RateLimited,
        "invalid_query" => SecurityEventType::InvalidQuery,
        "web_auth_login" => SecurityEventType::WebAuthLogin,
        "web_auth_failed" => SecurityEventType::WebAuthFailed,
        "web_auth_locked" => SecurityEventType::WebAuthLocked,
        "web_auth_password_changed" => SecurityEventType::WebAuthPasswordChanged,
        _ => SecurityEventType::AccessDenied,
    }
}

fn dns_transport_to_db(value: DnsTransport) -> &'static str {
    match value {
        DnsTransport::Udp => "udp",
        DnsTransport::Tcp => "tcp",
    }
}

fn dns_transport_from_db(value: &str) -> DnsTransport {
    match value {
        "tcp" => DnsTransport::Tcp,
        _ => DnsTransport::Udp,
    }
}

fn u64_to_db_i64(value: u64, field: &str) -> Result<i64, String> {
    i64::try_from(value).map_err(|_| format!("{field}超出数据库 INTEGER 范围"))
}

fn optional_u64_to_db_i64(value: Option<u64>, field: &str) -> Result<Option<i64>, String> {
    value.map(|value| u64_to_db_i64(value, field)).transpose()
}

fn db_i64_to_u64(index: usize, value: i64) -> rusqlite::Result<u64> {
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}

fn read_u64(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    db_i64_to_u64(index, row.get(index)?)
}

fn read_optional_u64(row: &Row<'_>, index: usize) -> rusqlite::Result<Option<u64>> {
    row.get::<_, Option<i64>>(index)?
        .map(|value| db_i64_to_u64(index, value))
        .transpose()
}

pub(crate) fn anonymize_ip(value: &str) -> String {
    value
        .parse::<IpAddr>()
        .map(anonymized_client_ip)
        .unwrap_or_else(|_| value.to_owned())
}

pub(crate) fn anonymized_client_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(addr) => {
            let [a, b, c, _] = addr.octets();
            format!("{a}.{b}.{c}.0")
        }
        IpAddr::V6(addr) => {
            let mut segments = addr.segments();
            segments[4..].fill(0);
            segments
                .iter()
                .map(|segment| format!("{segment:x}"))
                .collect::<Vec<_>>()
                .join(":")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn web_admin_credential_round_trip() {
        let db = Database::open_in_memory().expect("db should open");
        assert!(
            db.web_admin_credential()
                .expect("credential should read")
                .is_none()
        );
        assert!(!db.clear_web_admin_credential().expect("clear should work"));

        let created_at = db
            .create_web_admin_credential("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
            .expect("credential should be created")
            .expect("first create should win");
        assert_eq!(
            db.create_web_admin_credential("$argon2id$v=19$m=19456,t=2,p=1$b3RoZXI$b3RoZXI")
                .expect("duplicate create should be handled"),
            None,
            "首次设置不能覆盖已经存在的凭据"
        );
        assert_eq!(
            db.web_admin_credential()
                .expect("credential should read")
                .expect("credential should exist")
                .updated_at,
            created_at
        );
        assert!(db.clear_web_admin_credential().expect("clear should work"));

        let updated_at = db
            .save_web_admin_credential("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
            .expect("credential should save");
        let stored = db
            .web_admin_credential()
            .expect("credential should read")
            .expect("credential should exist");
        assert_eq!(
            stored.password_hash,
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"
        );
        assert_eq!(stored.updated_at, updated_at);

        db.save_web_admin_credential("$argon2id$v=19$m=19456,t=2,p=1$b3RoZXI$b3RoZXI")
            .expect("credential should overwrite");
        assert_eq!(
            db.web_admin_credential()
                .expect("credential should read")
                .expect("credential should exist")
                .password_hash,
            "$argon2id$v=19$m=19456,t=2,p=1$b3RoZXI$b3RoZXI",
            "重复写入只保留一条记录"
        );

        assert!(db.clear_web_admin_credential().expect("clear should work"));
        assert!(
            db.web_admin_credential()
                .expect("credential should read")
                .is_none()
        );
    }

    /// 密码凭据必须与 app_config 完全分离：配置导出走的是 app_config，
    /// 分开存才能保证导出的配置里天然不含密码哈希。
    #[test]
    fn web_admin_credential_is_not_part_of_app_config() {
        let db = Database::open_in_memory().expect("db should open");
        db.save_config(&AppConfig::default())
            .expect("config should save");
        db.save_web_admin_credential("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
            .expect("credential should save");
        let raw: String = db
            .lock()
            .expect("database should lock")
            .query_row("SELECT value FROM app_config WHERE id = 1", [], |row| {
                row.get(0)
            })
            .expect("config row should exist");
        assert!(!raw.contains("argon2id"));
        assert!(!raw.contains("password_hash"));

        let exported = db
            .load_config()
            .expect("config should load")
            .expect("config");
        let json = serde_json::to_string(&exported).expect("config should serialize");
        assert!(!json.contains("argon2id"));
    }

    #[test]
    fn web_auth_security_event_types_survive_a_round_trip() {
        let db = Database::open_in_memory().expect("db should open");
        let types = [
            SecurityEventType::WebAuthLogin,
            SecurityEventType::WebAuthFailed,
            SecurityEventType::WebAuthLocked,
            SecurityEventType::WebAuthPasswordChanged,
            SecurityEventType::AccessDenied,
            SecurityEventType::RateLimited,
        ];
        let events = types
            .iter()
            .enumerate()
            .map(|(index, event_type)| SecurityEvent {
                event_type: *event_type,
                protocol: DnsTransport::Tcp,
                client_ip: format!("192.168.1.{index}"),
                reason: format!("reason-{index}"),
                first_seen_at: 1_700_000_000 + index as u64,
                last_seen_at: 1_700_000_000 + index as u64,
                count: 1,
            })
            .collect::<Vec<_>>();
        db.append_security_events(&events)
            .expect("events should persist");
        let restored = db
            .recent_security_events(64)
            .expect("events should read back");
        assert_eq!(restored.len(), types.len());
        for event_type in types {
            assert!(
                restored.iter().any(|event| event.event_type == event_type),
                "{event_type:?} 应能原样读回"
            );
        }
    }

    fn sample_query_log(domain: &str) -> QueryLogEntry {
        QueryLogEntry {
            domain: domain.into(),
            query_type: 1,
            query_class: 1,
            transport: "udp".into(),
            response_source: "upstream".into(),
            response: None,
            client_ip: Some("192.168.1.42".into()),
            blocked: false,
            forwarded: true,
            failed: false,
            upstream_server: Some("223.5.5.5:53".into()),
            upstream_duration_ms: Some(12),
            processing_duration_ms: 12.5,
            error: None,
            matched_rule: None,
            rule_source: None,
            rule_type: None,
            important_overrode: false,
            allowlist_rule: None,
            traffic: TrafficTotals::default(),
            cache_outcome: CacheLookupOutcome::NotChecked,
        }
    }

    #[test]
    fn query_logs_support_diagnostic_filters_and_sorting() {
        let db = Database::open_in_memory().expect("db should open");
        let mut upstream = sample_query_log("upstream.example");
        upstream.processing_duration_ms = 3.0;
        let mut cached = sample_query_log("cache.example");
        cached.query_type = 28;
        cached.response_source = "cache".into();
        cached.processing_duration_ms = 18.0;
        let mut rewritten = sample_query_log("rewrite.example");
        rewritten.query_type = 65;
        rewritten.response_source = "rewrite".into();
        rewritten.processing_duration_ms = 8.0;
        db.insert_query_logs(&[(upstream, false), (cached, false), (rewritten, false)])
            .expect("query logs should save");

        let cached_logs = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: Some(1),
                filter: "all",
                search: "",
                domain: None,
                source: "cache",
                query_type: "aaaa",
                sort: "newest",
                cursor: None,
                page: 1,
                page_size: 20,
            })
            .expect("advanced query should load");
        assert_eq!(cached_logs.total, 1);
        assert_eq!(cached_logs.records[0].domain, "cache.example");

        let slowest = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: None,
                filter: "all",
                search: "",
                domain: None,
                source: "all",
                query_type: "all",
                sort: "slowest",
                cursor: None,
                page: 1,
                page_size: 20,
            })
            .expect("slow query sort should load");
        assert_eq!(slowest.records[0].domain, "cache.example");
    }

    #[test]
    fn query_logs_support_exact_domain_filtering() {
        let db = Database::open_in_memory().expect("database should open");
        db.insert_query_logs(&[
            (sample_query_log("example.com"), false),
            (sample_query_log("sub.example.com"), false),
            (sample_query_log("another.example"), false),
        ])
        .expect("query logs should save");

        let page = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: None,
                filter: "all",
                search: "",
                domain: Some("EXAMPLE.COM"),
                source: "all",
                query_type: "all",
                sort: "newest",
                cursor: None,
                page: 1,
                page_size: 20,
            })
            .expect("exact domain query should load");

        assert_eq!(page.total, 1);
        assert_eq!(page.records[0].domain, "example.com");
    }

    #[test]
    fn query_logs_support_stable_cursor_pagination() {
        let db = Database::open_in_memory().expect("database should open");
        let entries = (0..25)
            .map(|index| (sample_query_log(&format!("cursor-{index}.example")), false))
            .collect::<Vec<_>>();
        db.insert_query_logs(&entries).expect("logs should insert");

        let first = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: None,
                filter: "all",
                search: "",
                domain: None,
                source: "all",
                query_type: "all",
                sort: "newest",
                cursor: Some(""),
                page: 1,
                page_size: 20,
            })
            .expect("first cursor page should load");
        assert_eq!(first.records.len(), 20);
        assert_eq!(first.total, 25);
        let cursor = first.next_cursor.expect("first page should have a cursor");

        let second = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: None,
                filter: "all",
                search: "",
                domain: None,
                source: "all",
                query_type: "all",
                sort: "newest",
                cursor: Some(&cursor),
                page: 2,
                page_size: 20,
            })
            .expect("second cursor page should load");
        assert_eq!(second.records.len(), 5);
        assert!(second.next_cursor.is_none());
        let first_ids = first
            .records
            .iter()
            .map(|record| record.id)
            .collect::<HashSet<_>>();
        assert!(
            second
                .records
                .iter()
                .all(|record| !first_ids.contains(&record.id))
        );
    }

    #[test]
    #[ignore = "性能测试：按需生成 30000 条查询日志"]
    fn measures_large_query_log_workflows() {
        let db = Database::open_in_memory().expect("db should open");
        let entries = (0..30_000)
            .map(|index| {
                let mut entry = sample_query_log(&format!("host-{index}.example"));
                entry.query_type = if index % 3 == 0 { 28 } else { 1 };
                entry.response_source = if index % 4 == 0 {
                    "cache".into()
                } else {
                    "upstream".into()
                };
                entry.processing_duration_ms = f64::from(index % 250) / 10.0;
                (entry, false)
            })
            .collect::<Vec<_>>();
        db.insert_query_logs(&entries)
            .expect("performance fixture should save");

        let started = Instant::now();
        let page = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: Some(1),
                filter: "all",
                search: "",
                domain: None,
                source: "cache",
                query_type: "aaaa",
                sort: "slowest",
                cursor: None,
                page: 1,
                page_size: 50,
            })
            .expect("advanced query should load");
        let elapsed = started.elapsed();
        eprintln!(
            "advanced query log filter: {} records in {:.2?}",
            page.total, elapsed
        );
        assert_eq!(page.total, 2_500);
        assert!(elapsed < Duration::from_secs(2));

        let pagination_started = Instant::now();
        let first = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: Some(1),
                filter: "all",
                search: "",
                domain: None,
                source: "all",
                query_type: "all",
                sort: "newest",
                cursor: Some(""),
                page: 1,
                page_size: 200,
            })
            .expect("first cursor page should load");
        let cursor = first
            .next_cursor
            .as_deref()
            .expect("first page should continue");
        let second = db
            .query_logs_advanced(QueryLogQuery {
                retention_hours: 24,
                hours: Some(1),
                filter: "all",
                search: "",
                domain: None,
                source: "all",
                query_type: "all",
                sort: "newest",
                cursor: Some(cursor),
                page: 2,
                page_size: 200,
            })
            .expect("second cursor page should load");
        let pagination_elapsed = pagination_started.elapsed();
        let first_ids = first
            .records
            .iter()
            .map(|record| record.id)
            .collect::<HashSet<_>>();
        assert_eq!(first.total, 30_000);
        assert_eq!(first.records.len(), 200);
        assert_eq!(second.records.len(), 200);
        assert!(
            second
                .records
                .iter()
                .all(|record| !first_ids.contains(&record.id))
        );
        assert!(pagination_elapsed < Duration::from_secs(2));
        eprintln!("two cursor pages: {pagination_elapsed:.2?}");

        let stats_started = Instant::now();
        let stats = db.log_stats(24).expect("dashboard statistics should load");
        let stats_elapsed = stats_started.elapsed();
        assert_eq!(stats.queries, 30_000);
        assert_eq!(stats.forwarded, 30_000);
        assert!(stats_elapsed < Duration::from_secs(2));
        eprintln!("dashboard statistics: {stats_elapsed:.2?}");
    }

    #[test]
    fn traffic_bytes_accumulate_into_dashboard_totals() {
        let db = Database::open_in_memory().expect("db should open");
        let mut forwarded = sample_query_log("forward.example");
        forwarded.cache_outcome = CacheLookupOutcome::Miss;
        forwarded.traffic = TrafficTotals {
            client_bytes_in: 40,
            client_bytes_out: 120,
            upstream_bytes_out: 40,
            upstream_bytes_in: 120,
            cache_saved_bytes: 0,
        };
        let mut cached = sample_query_log("cache.example");
        cached.response_source = "cache".into();
        cached.forwarded = false;
        cached.cache_outcome = CacheLookupOutcome::Hit;
        cached.traffic = TrafficTotals {
            client_bytes_in: 30,
            client_bytes_out: 90,
            upstream_bytes_out: 0,
            upstream_bytes_in: 0,
            cache_saved_bytes: 120,
        };
        let mut blocked = sample_query_log("blocked.example");
        blocked.response_source = "blocked".into();
        blocked.blocked = true;
        blocked.forwarded = false;
        blocked.cache_outcome = CacheLookupOutcome::NotChecked;
        db.insert_query_logs(&[(forwarded, false), (cached, false), (blocked, false)])
            .expect("logs should insert");

        for hours in [24, 0] {
            let stats = db.log_stats(hours).expect("stats should load");
            let traffic = stats.traffic_totals;
            assert_eq!(stats.queries, 3, "保留 {hours} 小时时查询数应完整");
            assert_eq!(stats.cache_hits, 1, "保留 {hours} 小时时缓存命中数应持久化");
            assert_eq!(
                stats.cache_misses, 1,
                "保留 {hours} 小时时缓存未命中数应持久化"
            );
            assert_eq!(traffic.client_bytes_in, 70);
            assert_eq!(traffic.client_bytes_out, 210);
            assert_eq!(traffic.upstream_bytes_out, 40);
            assert_eq!(traffic.upstream_bytes_in, 120);
            // 命中缓存省下的是本该走的那一趟上游往返，不参与实际流量。
            assert_eq!(traffic.cache_saved_bytes, 120);
        }

        // 重建永久统计（如保留期切换或清理维护）必须保留 cache_hits / cache_misses。
        {
            let conn = db.lock().expect("db lock should succeed");
            rebuild_lifetime_statistics(&conn, None).expect("rebuild should succeed");
        }
        let rebuilt = db.log_stats(0).expect("rebuilt lifetime stats should load");
        assert_eq!(rebuilt.cache_hits, 1);
        assert_eq!(rebuilt.cache_misses, 1);
    }

    #[test]
    fn background_refresh_traffic_does_not_inflate_query_counts() {
        let db = Database::open_in_memory().expect("db should open");
        let client_query = QueryPersistenceEntry {
            entry: sample_query_log("client.example"),
            anonymize_client_ip: false,
            persist_log: true,
            persist_statistics: true,
            traffic_only: false,
        };
        let refresh = QueryPersistenceEntry {
            entry: QueryLogEntry::background_traffic(TrafficTotals {
                upstream_bytes_out: 44,
                upstream_bytes_in: 160,
                ..TrafficTotals::default()
            }),
            anonymize_client_ip: false,
            persist_log: false,
            persist_statistics: true,
            traffic_only: true,
        };
        db.insert_query_events(&[client_query, refresh])
            .expect("events should insert");

        let stats = db.log_stats(24).expect("stats should load");
        // 后台刷新是本机发起的，用户没查过，不能进查询数和域名排行。
        assert_eq!(stats.queries, 1);
        assert_eq!(stats.forwarded, 1);
        assert!(!stats.query_domains.contains_key(""));
        assert_eq!(stats.query_domains.len(), 1);
        // 但它打出去的上游字节是真实网络开销，必须计入流量。
        assert_eq!(stats.traffic_totals.upstream_bytes_out, 44);
        assert_eq!(stats.traffic_totals.upstream_bytes_in, 160);
    }

    #[test]
    fn migrates_blocklist_source_from_name_to_filter_id() {
        let db = Database::open_in_memory().expect("db should open");
        let config = AppConfig {
            filters: vec![crate::config::FilterSubscription {
                id: "hagezi-tif".into(),
                name: "HaGeZi TIF｜恶意威胁".into(),
                url: "https://example.invalid/tif.txt".into(),
                enabled: true,
                ..Default::default()
            }],
            ..AppConfig::default()
        };
        db.save_config(&config).expect("config should save");

        let conn = db.lock().expect("db should lock");
        // 造出 v0.2.6 的样子：统计与日志都按清单名记录。
        conn.execute(
            "INSERT INTO statistics_hourly (hour, dimension, value, blocked)
             VALUES (1, 'blocklist', 'HaGeZi TIF｜恶意威胁', 7),
                    (1, 'blocklist', '自定义规则', 3)",
            [],
        )
        .expect("hourly rows should insert");
        conn.execute(
            "INSERT INTO dashboard_summary_stats
                 (scope, dimension, value, blocked, first_seen_at, last_seen_at)
             VALUES ('all', 'blocklist', 'HaGeZi TIF｜恶意威胁', 7, 100, 200)",
            [],
        )
        .expect("summary row should insert");
        conn.execute(
            "INSERT INTO query_logs (timestamp, domain, blocked, rule_source)
             VALUES (1, 'a.example', 1, 'HaGeZi TIF｜恶意威胁'),
                    (2, 'b.example', 1, '自定义规则')",
            [],
        )
        .expect("log rows should insert");
        // 开库时迁移已经跑过一次（那会儿还没有配置），这里清掉标记重来。
        conn.execute(
            "DELETE FROM database_meta WHERE key = ?1",
            params![BLOCKLIST_SOURCE_ID_KEY],
        )
        .expect("marker should clear");

        migrate_blocklist_source_to_id(&conn).expect("migration should run");

        let hourly: String = conn
            .query_row(
                "SELECT value FROM statistics_hourly WHERE dimension='blocklist' AND blocked = 7",
                [],
                |row| row.get(0),
            )
            .expect("hourly row should exist");
        let summary: String = conn
            .query_row(
                "SELECT value FROM dashboard_summary_stats WHERE dimension='blocklist'",
                [],
                |row| row.get(0),
            )
            .expect("summary row should exist");
        let log: String = conn
            .query_row(
                "SELECT rule_source FROM query_logs WHERE domain = 'a.example'",
                [],
                |row| row.get(0),
            )
            .expect("log row should exist");
        // 清单按 ID 关联，改名不会再把历史切成两段。
        assert_eq!(hourly, "f:hagezi-tif");
        assert_eq!(summary, "f:hagezi-tif");
        assert_eq!(log, "f:hagezi-tif");

        // 内置来源没有清单 ID，保持原样。
        let builtin: String = conn
            .query_row(
                "SELECT rule_source FROM query_logs WHERE domain = 'b.example'",
                [],
                |row| row.get(0),
            )
            .expect("builtin log row should exist");
        assert_eq!(builtin, "自定义规则");
        let builtin_hourly: i64 = conn
            .query_row(
                "SELECT blocked FROM statistics_hourly WHERE value = '自定义规则'",
                [],
                |row| row.get(0),
            )
            .expect("builtin hourly row should exist");
        assert_eq!(builtin_hourly, 3);

        // 标记落库后不会重复迁移。
        assert!(database_meta_key_exists(&conn, BLOCKLIST_SOURCE_ID_KEY, "检查迁移标记").unwrap());
    }

    #[test]
    fn stores_config_and_query_logs() {
        let db = Database::open_in_memory().expect("db should open");
        let config = AppConfig {
            query_log_retention_hours: 6,
            ..AppConfig::default()
        };

        db.save_config(&config).expect("config should save");
        let stored = db
            .load_config()
            .expect("config should load")
            .expect("config should exist");

        assert_eq!(
            stored.query_log_retention_hours,
            config.query_log_retention_hours
        );

        db.insert_query_logs(&[
            (
                QueryLogEntry {
                    domain: "ads.example.org".into(),
                    query_type: 1,
                    query_class: 1,
                    transport: "udp".into(),
                    response_source: "blocked".into(),
                    response: Some(DnsResponseSummary {
                        code: 0,
                        answer_count: 1,
                        answers: vec![DnsResponseAnswer {
                            record_type: 1,
                            value: "0.0.0.0".into(),
                            ttl: 60,
                        }],
                        truncated: false,
                    }),
                    client_ip: Some("192.168.1.42".into()),
                    blocked: true,
                    forwarded: false,
                    failed: false,
                    upstream_server: None,
                    upstream_duration_ms: None,
                    processing_duration_ms: 0.26,
                    error: None,
                    matched_rule: Some("||example.org^".into()),
                    rule_source: Some("测试清单".into()),
                    rule_type: Some("suffix block".into()),
                    important_overrode: false,
                    allowlist_rule: None,
                    traffic: TrafficTotals::default(),
                    cache_outcome: CacheLookupOutcome::NotChecked,
                },
                true,
            ),
            (
                QueryLogEntry {
                    domain: "www.example.org".into(),
                    query_type: 28,
                    query_class: 1,
                    transport: "tcp".into(),
                    response_source: "upstream".into(),
                    response: Some(DnsResponseSummary {
                        code: 0,
                        answer_count: 1,
                        answers: vec![DnsResponseAnswer {
                            record_type: 28,
                            value: "2001:db8::1".into(),
                            ttl: 300,
                        }],
                        truncated: false,
                    }),
                    client_ip: Some("192.168.1.43".into()),
                    blocked: false,
                    forwarded: true,
                    failed: false,
                    upstream_server: Some("223.5.5.5:53".into()),
                    upstream_duration_ms: Some(24),
                    processing_duration_ms: 24.75,
                    error: None,
                    matched_rule: None,
                    rule_source: None,
                    rule_type: None,
                    important_overrode: false,
                    allowlist_rule: None,
                    traffic: TrafficTotals::default(),
                    cache_outcome: CacheLookupOutcome::NotChecked,
                },
                true,
            ),
        ])
        .expect("query logs should save");

        let stats = db.log_stats(6).expect("stats should load");
        assert_eq!(stats.queries, 2);
        assert_eq!(stats.blocked, 1);
        assert_eq!(stats.query_domains.get("ads.example.org"), Some(&1));
        assert_eq!(stats.blocked_domains.get("ads.example.org"), Some(&1));
        assert_eq!(stats.traffic.len(), 1);
        assert_eq!(stats.upstream_requests[0].upstream, "223.5.5.5:53");
        assert_eq!(stats.upstream_requests[0].requests, 1);
        assert_eq!(stats.upstream_avg_latency[0].upstream, "223.5.5.5:53");
        assert_eq!(stats.upstream_avg_latency[0].avg_ms, 24);
        // 两条日志的客户端 IP 匿名化后同属 192.168.1.0
        assert_eq!(stats.client_requests.get("192.168.1.0"), Some(&2));
        assert_eq!(stats.client_blocked.get("192.168.1.0"), Some(&1));
        assert_eq!(stats.blocklist_hits.get("测试清单"), Some(&1));
        assert_eq!(stats.blocklist_hits.len(), 1);

        let logs = db
            .query_logs(6, "all", "", 1, 20)
            .expect("logs should load");
        assert_eq!(logs.total, 2);
        assert_eq!(logs.records.len(), 2);
        assert_eq!(logs.records[0].domain, "www.example.org");
        assert_eq!(logs.records[0].query_type, Some(28));
        assert_eq!(logs.records[0].query_class, Some(1));
        assert_eq!(logs.records[0].transport.as_deref(), Some("tcp"));
        assert_eq!(logs.records[0].response_source.as_deref(), Some("upstream"));
        assert_eq!(
            logs.records[0]
                .response
                .as_ref()
                .map(|response| response.code),
            Some(0)
        );
        assert_eq!(
            logs.records[0]
                .response
                .as_ref()
                .and_then(|response| response.answers.first())
                .map(|answer| answer.value.as_str()),
            Some("2001:db8::1")
        );
        assert_eq!(logs.records[0].processing_duration_ms, Some(24.75));
        assert_eq!(logs.records[0].client_ip.as_deref(), Some("192.168.1.0"));

        let blocked_logs = db
            .query_logs(6, "blocked", "ads", 1, 20)
            .expect("blocked logs should load");
        assert_eq!(blocked_logs.total, 1);
        assert_eq!(blocked_logs.records.len(), 1);
        assert!(blocked_logs.records[0].blocked);
        assert_eq!(
            blocked_logs.records[0].matched_rule.as_deref(),
            Some("||example.org^")
        );

        {
            let conn = db.lock().expect("database should lock");
            conn.execute("UPDATE query_logs SET timestamp = 0", [])
                .expect("raw logs should become expired");
            conn.execute("UPDATE statistics_hourly SET hour = 0", [])
                .expect("hourly stats should become expired");
            conn.execute("UPDATE query_log_minute_stats SET minute = 0", [])
                .expect("minute stats should become expired");
            conn.execute("UPDATE query_log_domain_stats SET minute = 0", [])
                .expect("domain stats should become expired");
            conn.execute("UPDATE query_log_upstream_stats SET minute = 0", [])
                .expect("upstream stats should become expired");
            conn.execute("UPDATE query_log_client_stats SET minute = 0", [])
                .expect("client stats should become expired");
            conn.execute("UPDATE query_log_blocklist_stats SET minute = 0", [])
                .expect("blocklist stats should become expired");
        }
        db.prune_expired(1, 1, 1)
            .expect("expired data should prune");
        let expired = db.log_stats(1).expect("expired stats should prune");
        assert_eq!(expired.queries, 0);
        assert_eq!(expired.blocked, 0);
        assert!(expired.query_domains.is_empty());
    }

    fn sample_security_event(client_ip: &str, first_seen_at: u64, count: u64) -> SecurityEvent {
        SecurityEvent {
            event_type: SecurityEventType::AccessDenied,
            protocol: DnsTransport::Udp,
            client_ip: client_ip.to_string(),
            reason: "客户端不在允许网段".to_string(),
            first_seen_at,
            last_seen_at: first_seen_at + 1,
            count,
        }
    }

    #[test]
    fn security_event_deltas_accumulate_without_duplicate_rows() {
        let db = Database::open_in_memory().expect("db should open");
        let now = unix_now();
        let event = sample_security_event("192.168.1.9", now, 3);

        db.append_security_events(std::slice::from_ref(&event))
            .expect("first flush should succeed");
        // 同一条聚合事件的新增计数只累加到原行。
        let mut grown = event.clone();
        grown.count = 8;
        grown.last_seen_at = now + 5;
        db.append_security_events(std::slice::from_ref(&grown))
            .expect("second flush should succeed");

        let restored = db.recent_security_events(200).expect("events should load");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].count, 11);
        assert_eq!(restored[0].last_seen_at, now + 5);
        assert_eq!(restored[0].client_ip, "192.168.1.9");
        assert_eq!(restored[0].event_type, SecurityEventType::AccessDenied);
        assert_eq!(restored[0].protocol, DnsTransport::Udp);
    }

    #[test]
    fn security_events_are_returned_oldest_first_and_capped_by_limit() {
        let db = Database::open_in_memory().expect("db should open");
        let now = unix_now();
        let events = (0..5)
            .map(|index| sample_security_event(&format!("10.0.0.{index}"), now + index, 1))
            .collect::<Vec<_>>();
        db.append_security_events(&events)
            .expect("flush should succeed");

        let restored = db.recent_security_events(3).expect("events should load");
        assert_eq!(restored.len(), 3);
        // 取最近 3 条，但返回顺序与内存队列一致（旧 -> 新）。
        assert_eq!(restored[0].client_ip, "10.0.0.2");
        assert_eq!(restored[2].client_ip, "10.0.0.4");
    }

    #[test]
    fn expired_security_events_are_pruned_by_retention() {
        let db = Database::open_in_memory().expect("db should open");
        let now = unix_now();
        let fresh = sample_security_event("10.0.0.1", now, 1);
        let mut stale = sample_security_event("10.0.0.2", now.saturating_sub(48 * 3600), 1);
        stale.last_seen_at = now.saturating_sub(48 * 3600);
        db.append_security_events(&[fresh, stale])
            .expect("flush should succeed");

        db.prune_expired(24 * 365, 0, 24)
            .expect("prune should succeed");

        let restored = db.recent_security_events(200).expect("events should load");
        assert_eq!(restored.len(), 1);
        assert_eq!(restored[0].client_ip, "10.0.0.1");
    }

    #[test]
    fn clearing_security_events_empties_the_table() {
        let db = Database::open_in_memory().expect("db should open");
        let now = unix_now();
        db.append_security_events(&[sample_security_event("10.0.0.1", now, 1)])
            .expect("flush should succeed");
        db.clear_security_events().expect("clear should succeed");
        assert!(
            db.recent_security_events(200)
                .expect("events should load")
                .is_empty()
        );
    }

    #[test]
    fn finite_domain_rankings_aggregate_queries_and_blocks_in_one_window() {
        let db = Database::open_in_memory().expect("db should open");
        let current_hour = unix_now() / 3600;
        let previous_hour = current_hour.saturating_sub(1);
        {
            let conn = db.lock().expect("database should lock");
            conn.execute(
                "INSERT INTO statistics_hourly
                    (hour, dimension, value, queries, blocked)
                 VALUES
                    (?1, 'domain', 'popular.example', 80, 1),
                    (?2, 'domain', 'popular.example', 40, 2),
                    (?1, 'domain', 'blocked.example', 2, 50),
                    (?2, 'domain', 'blocked.example', 3, 30)",
                params![
                    u64_to_db_i64(current_hour, "测试当前小时").expect("hour should fit"),
                    u64_to_db_i64(previous_hour, "测试上一小时").expect("hour should fit"),
                ],
            )
            .expect("hourly domain statistics should insert");
        }

        let stats = db.log_stats(24).expect("finite statistics should load");
        assert_eq!(stats.query_domains.get("popular.example"), Some(&120));
        assert_eq!(stats.query_domains.get("blocked.example"), Some(&5));
        assert_eq!(stats.blocked_domains.get("popular.example"), Some(&3));
        assert_eq!(stats.blocked_domains.get("blocked.example"), Some(&80));
    }

    #[test]
    fn query_log_search_index_preserves_like_results_and_stays_in_sync() {
        let db = Database::open_in_memory().expect("db should open");
        let mut blocked = sample_query_log("ads.example.org");
        blocked.blocked = true;
        blocked.forwarded = false;
        blocked.upstream_server = None;
        blocked.error = Some("命中过滤规则".into());
        let safe = sample_query_log("safe.test");
        db.insert_query_logs(&[(blocked, false), (safe, false)])
            .expect("query logs should save");

        let by_domain = db
            .query_logs(24, "all", "example", 1, 20)
            .expect("domain substring should search");
        assert_eq!(by_domain.total, 1);
        assert_eq!(by_domain.records[0].domain, "ads.example.org");

        let by_client = db
            .query_logs(24, "all", "168.1", 1, 20)
            .expect("client substring should search");
        assert_eq!(by_client.total, 2);
        let by_upstream = db
            .query_logs(24, "all", "223.5", 1, 20)
            .expect("upstream substring should search");
        assert_eq!(by_upstream.total, 1);
        let by_error = db
            .query_logs(24, "all", "过滤规则", 1, 20)
            .expect("error substring should search");
        assert_eq!(by_error.total, 1);

        let beyond_last_page = db
            .query_logs(24, "all", "example", 2, 20)
            .expect("超出末页仍应返回搜索总数");
        assert!(beyond_last_page.records.is_empty());
        assert_eq!(beyond_last_page.total, 1);

        // 少于三个字符和 LIKE 通配符保持原语义，自动回退到原查询。
        assert_eq!(
            db.query_logs(24, "all", "ad", 1, 20)
                .expect("short search should fall back")
                .total,
            1
        );
        assert_eq!(
            db.query_logs(24, "all", "%", 1, 20)
                .expect("wildcard search should fall back")
                .total,
            2
        );

        let conn = db.lock().expect("database should lock");
        let search_plan = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT COUNT(*) FROM query_logs
                 WHERE timestamp >= 0
                   AND id IN (
                       SELECT rowid FROM query_logs_search
                       WHERE domain LIKE '%missing-value%'
                   )",
            )
            .and_then(|mut stmt| {
                stmt.query_map([], |row| row.get::<_, String>(3))?
                    .collect::<rusqlite::Result<Vec<_>>>()
            })
            .expect("search query plan should load");
        assert!(
            search_plan
                .iter()
                .any(|detail| detail.contains("VIRTUAL TABLE INDEX"))
        );
        drop(conn);

        db.clear_query_logs().expect("query logs should clear");
        assert_eq!(
            db.query_logs(24, "all", "example", 1, 20)
                .expect("cleared search index should remain readable")
                .total,
            0
        );
    }

    #[test]
    fn filtered_query_logs_use_partial_time_indexes() {
        let db = Database::open_in_memory().expect("db should open");
        let conn = db.lock().expect("database should lock");
        for (predicate, index) in [
            ("blocked = 1", "idx_query_logs_blocked_timestamp"),
            ("failed = 1", "idx_query_logs_failed_timestamp"),
            (
                "blocked = 0 AND failed = 0",
                "idx_query_logs_processed_timestamp",
            ),
        ] {
            let sql = format!(
                "EXPLAIN QUERY PLAN
                 SELECT id FROM query_logs INDEXED BY {index}
                 WHERE timestamp >= 0 AND {predicate}
                 ORDER BY timestamp DESC, id DESC LIMIT 50"
            );
            let details = conn
                .prepare(&sql)
                .and_then(|mut stmt| {
                    stmt.query_map([], |row| row.get::<_, String>(3))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .expect("filter query plan should load");
            assert!(
                details.iter().any(|detail| detail.contains(index)),
                "{predicate} should use {index}: {details:?}"
            );
        }
    }

    #[test]
    fn dashboard_summary_migrates_to_partial_ranking_indexes() {
        let db = Database::open_in_memory().expect("db should open");
        let conn = db.lock().expect("database should lock");
        conn.execute_batch(
            "DROP INDEX idx_dashboard_summary_queries_nonzero;
             DROP INDEX idx_dashboard_summary_blocked_nonzero;
             DROP INDEX idx_dashboard_summary_requests_nonzero;
             CREATE INDEX idx_dashboard_summary_queries
                 ON dashboard_summary_stats(scope, dimension, queries DESC, value);
             CREATE INDEX idx_dashboard_summary_blocked
                 ON dashboard_summary_stats(scope, dimension, blocked DESC, value);
             CREATE INDEX idx_dashboard_summary_requests
                 ON dashboard_summary_stats(scope, dimension, requests DESC, value);",
        )
        .expect("legacy dashboard indexes should create");

        init_schema(&conn).expect("dashboard indexes should migrate");
        init_schema(&conn).expect("dashboard index migration should be idempotent");

        let legacy_indexes: u64 = conn
            .query_row(
                "SELECT COUNT(*)
                 FROM sqlite_master
                 WHERE type = 'index'
                   AND name IN (
                       'idx_dashboard_summary_queries',
                       'idx_dashboard_summary_blocked',
                       'idx_dashboard_summary_requests'
                   )",
                [],
                |row| read_u64(row, 0),
            )
            .expect("legacy dashboard indexes should count");
        assert_eq!(legacy_indexes, 0);

        for (index, count_column, predicate, dimension) in [
            (
                "idx_dashboard_summary_queries_nonzero",
                "queries",
                "queries > 0",
                "domain",
            ),
            (
                "idx_dashboard_summary_blocked_nonzero",
                "blocked",
                "blocked > 0",
                "domain",
            ),
            (
                "idx_dashboard_summary_requests_nonzero",
                "requests",
                "requests > 0",
                "upstream",
            ),
        ] {
            let index_sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    params![index],
                    |row| row.get(0),
                )
                .expect("partial dashboard index should exist exactly once");
            assert!(
                index_sql.contains(&format!("WHERE {predicate}")),
                "{index} should retain its partial predicate: {index_sql}"
            );

            let explain_sql = format!(
                "EXPLAIN QUERY PLAN
                 SELECT value, {count_column}
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = ?1 AND {predicate}
                 ORDER BY {count_column} DESC, value ASC
                 LIMIT 200"
            );
            let details = conn
                .prepare(&explain_sql)
                .and_then(|mut stmt| {
                    stmt.query_map(params![dimension], |row| row.get::<_, String>(3))?
                        .collect::<rusqlite::Result<Vec<_>>>()
                })
                .expect("dashboard ranking query plan should load");
            assert!(
                details.iter().any(|detail| detail.contains(index)),
                "{predicate} ranking should use {index}: {details:?}"
            );
        }
    }

    fn seed_hourly_bytes(conn: &Connection, hour: i64) {
        for dimension in ["total", "domain", "client"] {
            for i in 1..=2 {
                conn.execute(
                    "INSERT INTO statistics_hourly (hour, dimension, value, queries, client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes)
                     VALUES (?1, ?2, '', 1, ?3, ?3*2, ?3*3, ?3*4, ?3*5)",
                    params![hour+i, dimension, i],
                ).unwrap();
            }
        }
    }

    fn assert_lifetime_bytes(conn: &Connection) {
        for dimension in ["total", "domain", "client"] {
            let bytes: [i64; 5] = conn.query_row(
                "SELECT client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes
                 FROM dashboard_summary_stats WHERE scope='all' AND dimension=?1 AND value=''",
                [dimension], |r| Ok([r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?])
            ).unwrap();
            assert_eq!(bytes, [3, 6, 9, 12, 15], "{dimension}");
        }
    }

    #[test]
    fn pre_hourly_summary_preserves_bytes_when_first_migrated_to_lifetime() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.lock().unwrap();
        for dimension in ["total", "domain", "client"] {
            conn.execute("INSERT INTO dashboard_summary_stats(scope,dimension,value,first_seen_at,last_seen_at,client_bytes_in,client_bytes_out,upstream_bytes_out,upstream_bytes_in,cache_saved_bytes)
                VALUES('all',?1,'',3600,7200,3,6,9,12,15)",[dimension]).unwrap();
        }
        backfill_hourly_statistics_if_empty(&conn).unwrap();
        conn.execute(
            "DELETE FROM database_meta WHERE key=?1",
            [LIFETIME_STATISTICS_INITIALIZED_KEY],
        )
        .unwrap();
        initialize_lifetime_statistics(&conn).unwrap();
        assert_lifetime_bytes(&conn);
    }

    #[test]
    fn first_lifetime_migration_preserves_all_traffic_columns() {
        let db = Database::open_in_memory().unwrap();
        let conn = db.lock().unwrap();
        seed_hourly_bytes(&conn, 9);
        conn.execute(
            "DELETE FROM database_meta WHERE key=?1",
            [LIFETIME_STATISTICS_INITIALIZED_KEY],
        )
        .unwrap();
        initialize_lifetime_statistics(&conn).unwrap();
        initialize_lifetime_statistics(&conn).unwrap();
        assert_lifetime_bytes(&conn);
    }

    #[test]
    fn switching_to_lifetime_preserves_only_retained_traffic_bytes() {
        let db = Database::open_in_memory().unwrap();
        let mut config = AppConfig {
            statistics_retention_hours: 24,
            ..Default::default()
        };
        db.save_config(&config).unwrap();
        {
            let conn = db.lock().unwrap();
            seed_hourly_bytes(&conn, 10);
            seed_hourly_bytes(&conn, (unix_now() / 3600) as i64 - 3);
        }
        config.statistics_retention_hours = 0;
        db.save_config(&config).unwrap();
        assert_lifetime_bytes(&db.lock().unwrap());
    }

    #[test]
    fn blocklist_marker_failure_rolls_back_and_retry_merges_once() {
        let db = Database::open_in_memory().unwrap();
        let config = AppConfig::default();
        db.save_config(&config).unwrap();
        let filter = &config.filters[0];
        let tag = config::filter_source_tag(&filter.id);
        let conn = db.lock().unwrap();
        conn.execute(
            "DELETE FROM database_meta WHERE key=?1",
            [BLOCKLIST_SOURCE_ID_KEY],
        )
        .unwrap();
        for (source, n) in [(&filter.name, 2), (&tag, 3)] {
            conn.execute("INSERT INTO statistics_hourly(hour, dimension, value, blocked, client_bytes_in) VALUES(1,'blocklist',?1,?2,?2)", params![source,n]).unwrap();
            conn.execute("INSERT INTO dashboard_summary_stats(scope,dimension,value,blocked,cache_saved_bytes,first_seen_at,last_seen_at) VALUES('all','blocklist',?1,?2,?2,1,1)",params![source,n]).unwrap();
        }
        conn.execute("INSERT INTO query_logs(timestamp,domain,blocked,rule_source) VALUES(1,'test.example',1,?1)", [&filter.name]).unwrap();
        conn.execute_batch("CREATE TEMP TRIGGER fail_marker BEFORE INSERT ON database_meta BEGIN SELECT RAISE(ABORT,'marker'); END").unwrap();
        assert!(migrate_blocklist_source_to_id(&conn).is_err());
        let counts = |sql: &str, source: &str| {
            conn.query_row(sql, [source], |r| r.get::<_, i64>(0))
                .unwrap()
        };
        let hourly = "SELECT client_bytes_in FROM statistics_hourly WHERE value=?1";
        let summary = "SELECT cache_saved_bytes FROM dashboard_summary_stats WHERE value=?1";
        let logs = "SELECT COUNT(*) FROM query_logs WHERE rule_source=?1";
        assert_eq!(
            (
                counts(hourly, &filter.name),
                counts(hourly, &tag),
                counts(summary, &filter.name),
                counts(logs, &filter.name)
            ),
            (2, 3, 2, 1)
        );
        assert!(!database_meta_key_exists(&conn, BLOCKLIST_SOURCE_ID_KEY, "marker").unwrap());
        conn.execute_batch("DROP TRIGGER fail_marker").unwrap();
        migrate_blocklist_source_to_id(&conn).unwrap();
        migrate_blocklist_source_to_id(&conn).unwrap();
        assert_eq!(
            (
                counts(hourly, &tag),
                counts(summary, &tag),
                counts(logs, &tag)
            ),
            (5, 5, 1)
        );
    }

    #[test]
    fn future_database_config_is_rejected_without_rewriting_row() {
        let db = Database::open_in_memory().unwrap();
        let raw = format!(
            r#"{{"schema_version":{},"future_field":"preserve"}}"#,
            config::CURRENT_CONFIG_SCHEMA_VERSION + 1
        );
        db.lock()
            .unwrap()
            .execute(
                "INSERT INTO app_config(id,value,updated_at) VALUES(1,?1,99)",
                [&raw],
            )
            .unwrap();
        assert!(db.load_or_default_config().unwrap_err().contains("高于"));
        assert!(
            db.save_config(&AppConfig::default())
                .unwrap_err()
                .contains("高于")
        );
        assert!(
            init_schema(&db.lock().unwrap())
                .unwrap_err()
                .contains("高于")
        );
        let saved: String = db
            .lock()
            .unwrap()
            .query_row("SELECT value FROM app_config", [], |r| r.get(0))
            .unwrap();
        assert_eq!(saved, raw);
    }

    #[test]
    fn permanent_statistics_survive_hourly_detail_pruning() {
        let db = Database::open_in_memory().expect("db should open");
        db.insert_query_logs(&[(sample_query_log("old.example"), false)])
            .expect("statistics should save");
        {
            let conn = db.lock().expect("database should lock");
            conn.execute("UPDATE statistics_hourly SET hour = 1", [])
                .expect("hourly detail should become old");
        }

        db.prune_expired(24, 0, 24)
            .expect("permanent statistics should prune bounded detail");
        let permanent = db.log_stats(0).expect("permanent statistics should load");
        assert_eq!(permanent.queries, 1);
        assert_eq!(permanent.query_domains.get("old.example"), Some(&1));
        let finite = db.log_stats(24).expect("finite statistics should load");
        assert_eq!(finite.queries, 0);
        assert!(finite.query_domains.is_empty());

        let conn = db.lock().expect("database should lock");
        let hourly_rows: u64 = conn
            .query_row("SELECT COUNT(*) FROM statistics_hourly", [], |row| {
                read_u64(row, 0)
            })
            .expect("hourly rows should count");
        assert_eq!(hourly_rows, 0);
    }

    #[test]
    fn lifetime_statistics_migration_aggregates_existing_hourly_rows_once() {
        let db = Database::open_in_memory().expect("db should open");
        let conn = db.lock().expect("database should lock");
        conn.execute(
            "DELETE FROM database_meta WHERE key = ?1",
            params![LIFETIME_STATISTICS_INITIALIZED_KEY],
        )
        .expect("lifetime migration marker should clear");
        conn.execute(
            "DELETE FROM dashboard_summary_stats WHERE scope = 'all'",
            [],
        )
        .expect("lifetime summary should clear");
        conn.execute_batch(
            "INSERT INTO statistics_hourly
                (hour, dimension, value, queries, blocked)
             VALUES
                (10, 'total', '', 3, 1),
                (11, 'total', '', 4, 2),
                (10, 'domain', 'ads.example', 3, 1),
                (11, 'domain', 'ads.example', 4, 2);",
        )
        .expect("old hourly statistics should insert");

        initialize_lifetime_statistics(&conn).expect("lifetime statistics should migrate");
        initialize_lifetime_statistics(&conn).expect("lifetime migration should be idempotent");
        let totals: (u64, u64, u64, u64) = conn
            .query_row(
                "SELECT queries, blocked, first_seen_at, last_seen_at
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'total' AND value = ''",
                [],
                |row| {
                    Ok((
                        read_u64(row, 0)?,
                        read_u64(row, 1)?,
                        read_u64(row, 2)?,
                        read_u64(row, 3)?,
                    ))
                },
            )
            .expect("lifetime totals should load");
        assert_eq!(totals, (7, 3, 10 * 3600, 11 * 3600));
    }

    #[test]
    fn finite_retention_defers_lifetime_updates_until_switching_to_permanent() {
        let db = Database::open_in_memory().expect("db should open");
        let finite = AppConfig {
            statistics_retention_hours: 24,
            ..AppConfig::default()
        };
        db.save_config(&finite).expect("finite config should save");
        db.insert_query_logs(&[(sample_query_log("retained.example"), false)])
            .expect("finite statistics should save");
        {
            let conn = db.lock().expect("database should lock");
            let lifetime_rows: u64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM dashboard_summary_stats WHERE scope = 'all'",
                    [],
                    |row| read_u64(row, 0),
                )
                .expect("lifetime rows should count");
            assert_eq!(lifetime_rows, 0);
        }

        let permanent = AppConfig {
            statistics_retention_hours: 0,
            ..finite
        };
        db.save_config(&permanent)
            .expect("permanent config should rebuild lifetime statistics");
        let stats = db.log_stats(0).expect("permanent statistics should load");
        assert_eq!(stats.queries, 1);
        assert_eq!(stats.query_domains.get("retained.example"), Some(&1));
    }

    #[test]
    fn switching_to_permanent_rolls_back_summary_when_config_save_fails() {
        let db = Database::open_in_memory().expect("db should open");
        let finite = AppConfig {
            statistics_retention_hours: 24,
            ..AppConfig::default()
        };
        db.save_config(&finite).expect("finite config should save");
        db.insert_query_logs(&[(sample_query_log("retained.example"), false)])
            .expect("finite statistics should save");
        {
            let conn = db.lock().expect("database should lock");
            conn.execute_batch(
                "CREATE TRIGGER reject_config_update
                 BEFORE UPDATE ON app_config
                 BEGIN
                    SELECT RAISE(ABORT, 'reject test config update');
                 END;",
            )
            .expect("failure trigger should create");
        }

        let permanent = AppConfig {
            statistics_retention_hours: 0,
            ..finite
        };
        assert!(db.save_config(&permanent).is_err());
        assert_eq!(db.statistics_retention_hours.load(Ordering::Relaxed), 24);

        let conn = db.lock().expect("database should lock");
        let lifetime_rows: u64 = conn
            .query_row(
                "SELECT COUNT(*) FROM dashboard_summary_stats WHERE scope = 'all'",
                [],
                |row| read_u64(row, 0),
            )
            .expect("lifetime rows should count");
        assert_eq!(lifetime_rows, 0);
    }

    #[test]
    fn query_log_and_statistics_can_persist_independently() {
        let db = Database::open_in_memory().expect("db should open");
        let sample = QueryLogEntry {
            domain: "separate.example".into(),
            query_type: 1,
            query_class: 1,
            transport: "udp".into(),
            response_source: "upstream".into(),
            response: None,
            client_ip: Some("192.168.1.10".into()),
            blocked: false,
            forwarded: true,
            failed: false,
            upstream_server: Some("223.5.5.5:53".into()),
            upstream_duration_ms: Some(8),
            processing_duration_ms: 8.5,
            error: None,
            matched_rule: None,
            rule_source: None,
            rule_type: None,
            important_overrode: false,
            allowlist_rule: None,
            traffic: TrafficTotals::default(),
            cache_outcome: CacheLookupOutcome::NotChecked,
        };

        db.insert_query_events(&[QueryPersistenceEntry {
            entry: sample.clone(),
            anonymize_client_ip: false,
            persist_log: true,
            persist_statistics: false,
            traffic_only: false,
        }])
        .expect("log-only event should persist");
        assert_eq!(
            db.query_logs(24, "all", "", 1, 20)
                .expect("logs should load")
                .total,
            1
        );
        assert_eq!(db.log_stats(24).expect("stats should load").queries, 0);

        db.insert_query_events(&[QueryPersistenceEntry {
            entry: sample.clone(),
            anonymize_client_ip: false,
            persist_log: false,
            persist_statistics: true,
            traffic_only: false,
        }])
        .expect("statistics-only event should persist");
        assert_eq!(
            db.query_logs(24, "all", "", 1, 20)
                .expect("logs should load")
                .total,
            1
        );
        assert_eq!(db.log_stats(24).expect("stats should load").queries, 1);

        {
            let conn = db.lock().expect("database should lock");
            conn.execute("UPDATE query_logs SET timestamp = 0", [])
                .expect("log should become expired");
            conn.execute("UPDATE statistics_hourly SET hour = 24", [])
                .expect("statistics should become old");
        }
        db.prune_expired(1, 0, 1)
            .expect("permanent statistics should not prune");
        assert_eq!(
            db.query_logs(1, "all", "", 1, 20)
                .expect("expired log should be removed")
                .total,
            0
        );
        assert_eq!(
            db.log_stats(0)
                .expect("permanent statistics should remain")
                .queries,
            1
        );

        db.insert_query_events(&[QueryPersistenceEntry {
            entry: sample.clone(),
            anonymize_client_ip: false,
            persist_log: true,
            persist_statistics: true,
            traffic_only: false,
        }])
        .expect("combined event should persist");
        db.clear_statistics().expect("statistics should clear");
        assert_eq!(
            db.query_logs(24, "all", "", 1, 20)
                .expect("query log should remain after clearing statistics")
                .total,
            1
        );
        assert_eq!(
            db.log_stats(0).expect("statistics should be empty").queries,
            0
        );
        {
            let conn = db.lock().expect("database should lock");
            init_schema(&conn).expect("schema should reinitialize");
        }
        assert_eq!(
            db.log_stats(0)
                .expect("cleared statistics should not backfill")
                .queries,
            0
        );

        db.insert_query_events(&[QueryPersistenceEntry {
            entry: sample,
            anonymize_client_ip: false,
            persist_log: false,
            persist_statistics: true,
            traffic_only: false,
        }])
        .expect("statistics should resume after clearing");
        db.clear_query_logs().expect("query logs should clear");
        assert_eq!(
            db.query_logs(24, "all", "", 1, 20)
                .expect("query logs should be empty")
                .total,
            0
        );
        assert_eq!(
            db.log_stats(0)
                .expect("statistics should remain after clearing logs")
                .queries,
            1
        );
    }

    #[test]
    fn traffic_keeps_thirty_days_independently_from_statistics_retention() {
        let db = Database::open_in_memory().expect("db should open");
        let old_hour = unix_now().saturating_sub(10 * 24 * 3600) / 3600;
        {
            let conn = db.lock().expect("database should lock");
            conn.execute(
                "INSERT INTO statistics_hourly
                    (hour, dimension, value, queries, blocked)
                 VALUES (?1, 'total', '', 7, 2), (?1, 'domain', 'old.example', 7, 2)",
                params![u64_to_db_i64(old_hour, "测试统计小时").expect("hour should fit")],
            )
            .expect("old statistics should insert");
        }

        db.prune_expired(1, 24, 1)
            .expect("short statistics retention should prune");
        let stats = db.log_stats(24).expect("statistics should load");

        assert_eq!(stats.queries, 0);
        assert!(stats.query_domains.is_empty());
        assert_eq!(
            stats
                .traffic
                .iter()
                .map(|bucket| bucket.queries)
                .sum::<u64>(),
            7
        );
        let conn = db.lock().expect("database should lock");
        let old_domains: u64 = conn
            .query_row(
                "SELECT COUNT(*) FROM statistics_hourly
                 WHERE dimension = 'domain' AND hour = ?1",
                params![u64_to_db_i64(old_hour, "测试统计小时").expect("hour should fit")],
                |row| read_u64(row, 0),
            )
            .expect("old domain rows should count");
        assert_eq!(old_domains, 0);
    }

    #[test]
    fn anonymizes_client_ip() {
        assert_eq!(anonymize_ip("192.168.1.42"), "192.168.1.0");
        assert_eq!(anonymize_ip("not-an-ip"), "not-an-ip");
    }

    /// 完整迁移链路：旧结构库打开后应重建搜索索引、压缩一次并清除标记；
    /// 再次打开必须不再压缩，否则每次启动都要白付一次 VACUUM。
    #[test]
    fn legacy_search_migration_rebuilds_and_compacts_once() {
        let dir = std::env::temp_dir().join(format!(
            "dnsblackhole-migrate-{}-{}",
            std::process::id(),
            unix_now()
        ));
        fs::create_dir_all(&dir).expect("temp dir should create");
        let file = crate::storage::database_path(&dir);
        {
            let conn = Connection::open(&file).expect("legacy db should create");
            conn.execute_batch(
                "
                CREATE TABLE query_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp INTEGER NOT NULL,
                    domain TEXT NOT NULL,
                    client_ip TEXT,
                    blocked INTEGER NOT NULL DEFAULT 0,
                    forwarded INTEGER NOT NULL DEFAULT 0,
                    failed INTEGER NOT NULL DEFAULT 0,
                    error TEXT,
                    upstream_server TEXT
                );
                -- 旧结构：缺少 columnsize = 0
                CREATE VIRTUAL TABLE query_logs_search USING fts5(
                    domain, client_ip, upstream_server, error,
                    content = 'query_logs', content_rowid = 'id',
                    tokenize = 'trigram', detail = 'none'
                );
                ",
            )
            .expect("legacy schema should create");
            for i in 0..200 {
                conn.execute(
                    "INSERT INTO query_logs (timestamp, domain, client_ip)
                     VALUES (?1, ?2, '192.168.1.9')",
                    params![1000 + i, format!("legacy-{i}.example.org")],
                )
                .expect("legacy rows should insert");
            }
            conn.execute(
                "INSERT INTO query_logs_search(query_logs_search) VALUES('rebuild')",
                [],
            )
            .expect("legacy index should build");
        }

        let first = Database::open(&dir).expect("legacy db should migrate");
        {
            let conn = first.lock().expect("db should lock");
            assert!(
                !sqlite_object_exists(&conn, "table", "query_logs_search_docsize")
                    .expect("docsize probe should run"),
                "迁移后不应再有 docsize 影子表"
            );
            assert!(
                !database_meta_key_exists(&conn, PENDING_COMPACTION_KEY, "检查待压缩标记")
                    .expect("pending probe should run"),
                "压缩成功后应清除待压缩标记"
            );
            let hits: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM query_logs_search WHERE domain LIKE '%legacy-7%'",
                    [],
                    |row| row.get(0),
                )
                .expect("search should run");
            assert!(hits > 0, "迁移后搜索索引应已重建并可用");
        }
        drop(first);
        let size_after_migration = fs::metadata(&file).expect("db file should stat").len();

        // 第二次打开：结构已是新版，不应再触发压缩
        let second = Database::open(&dir).expect("db should reopen");
        {
            let conn = second.lock().expect("db should lock");
            assert!(
                !database_meta_key_exists(&conn, PENDING_COMPACTION_KEY, "检查待压缩标记")
                    .expect("pending probe should run"),
                "重复打开不应重新标记待压缩"
            );
        }
        drop(second);
        assert_eq!(
            size_after_migration,
            fs::metadata(&file).expect("db file should stat").len(),
            "重复打开不应再压缩数据库"
        );

        fs::remove_dir_all(&dir).expect("temp dir should remove");
    }

    /// 在真实库副本上验证升级实际回收多少空间。默认跳过，手动执行：
    ///   $env:DNSBLACKHOLE_MIGRATE_DIR="<含 dnsblackhole.sqlite3 副本的目录>"
    ///   cargo test --release --lib measures_real_scale_storage -- --ignored --nocapture
    #[test]
    #[ignore]
    fn measures_real_scale_storage_reclaim() {
        let dir = std::path::PathBuf::from(
            std::env::var("DNSBLACKHOLE_MIGRATE_DIR")
                .expect("需要设置 DNSBLACKHOLE_MIGRATE_DIR 指向含库副本的目录"),
        );
        let file = crate::storage::database_path(&dir);
        let size_mib = |path: &std::path::Path| {
            std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) as f64 / 1048576.0
        };
        let before = size_mib(&file);

        // Database::open 会跑 init_schema（含 columnsize=0 重建）并按标记自动压缩一次
        let started = Instant::now();
        let db = Database::open(&dir).expect("库副本应能打开并迁移");
        let migrate_ms = started.elapsed().as_millis();
        let after = size_mib(&file);

        let (rows, docsize_left, pending_left, hits) = {
            let conn = db.lock().expect("db should lock");
            let rows: i64 = conn
                .query_row("SELECT COUNT(*) FROM query_logs", [], |row| row.get(0))
                .expect("rows should read");
            let docsize = sqlite_object_exists(&conn, "table", "query_logs_search_docsize")
                .expect("docsize probe should run");
            let pending = database_meta_key_exists(&conn, PENDING_COMPACTION_KEY, "检查待压缩标记")
                .expect("pending probe should run");
            let hits: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM query_logs_search WHERE domain LIKE '%.com'",
                    [],
                    |row| row.get(0),
                )
                .expect("search should run");
            (rows, docsize, pending, hits)
        };
        assert!(!docsize_left, "迁移后不应再有 docsize 影子表");
        assert!(!pending_left, "压缩完成后应清除待压缩标记");
        assert!(after < before, "迁移后文件应真正缩小：{before} -> {after}");
        assert!(hits > 0, "迁移后搜索索引应仍可用");

        println!("\n===== 存储瘦身实测（真实库副本，一次 Database::open）=====");
        println!("  日志行数：      {rows:>10}");
        println!("  迁移前：        {before:>10.2} MiB");
        println!("  迁移后：        {after:>10.2} MiB");
        println!(
            "  回收：          {:>10.2} MiB（{:.1}%）",
            before - after,
            (before - after) / before * 100.0
        );
        println!("  迁移+压缩耗时： {migrate_ms:>10} ms（一次性）");
        println!("  迁移后搜索命中：{hits} 条");
    }

    /// 在真实库副本上量化 trigram 搜索的端到端分页耗时。默认跳过：
    ///   $env:DNSBLACKHOLE_MIGRATE_DIR="<含 dnsblackhole.sqlite3 副本的目录>"
    ///   cargo test --release --lib measures_real_scale_query_log_search -- --ignored --nocapture
    #[test]
    #[ignore]
    fn measures_real_scale_query_log_search() {
        let dir = std::path::PathBuf::from(
            std::env::var("DNSBLACKHOLE_MIGRATE_DIR")
                .expect("需要设置 DNSBLACKHOLE_MIGRATE_DIR 指向含库副本的目录"),
        );
        let db = Database::open(&dir).expect("库副本应能打开");
        let mut runs = Vec::new();
        let mut matched = 0;
        for _ in 0..5 {
            let started = Instant::now();
            let page = db
                .query_logs(24, "all", "google", 1, 50)
                .expect("真实库搜索应成功");
            runs.push(started.elapsed().as_millis());
            matched = page.total;
            assert!(!page.records.is_empty());
        }
        let median = {
            let mut sorted = runs.clone();
            sorted.sort_unstable();
            sorted[sorted.len() / 2]
        };
        println!("\n===== 真实库日志模糊搜索（总数与分页单 SQL）=====");
        println!("  命中：{matched} 条");
        println!("  耗时：{median} ms（中位）  {runs:?}");
    }

    /// 旧库的搜索索引带 columnsize = 1，升级后应改用 columnsize = 0：
    /// docsize 影子表消失、内容被重建、搜索结果不变。
    #[test]
    fn migrates_legacy_sized_query_log_search() {
        let conn = Connection::open_in_memory().expect("db should open");
        conn.execute_batch(
            "
            CREATE TABLE query_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                domain TEXT NOT NULL,
                client_ip TEXT,
                blocked INTEGER NOT NULL DEFAULT 0,
                forwarded INTEGER NOT NULL DEFAULT 0,
                failed INTEGER NOT NULL DEFAULT 0,
                error TEXT,
                upstream_server TEXT
            );
            INSERT INTO query_logs (timestamp, domain, client_ip, error, upstream_server)
            VALUES (1000, 'ads.example.org', '192.168.1.5', '上游超时', '1.1.1.1:53');
            -- 旧结构：没有 columnsize = 0
            CREATE VIRTUAL TABLE query_logs_search USING fts5(
                domain, client_ip, upstream_server, error,
                content = 'query_logs', content_rowid = 'id',
                tokenize = 'trigram', detail = 'none'
            );
            INSERT INTO query_logs_search(query_logs_search) VALUES('rebuild');
            ",
        )
        .expect("legacy search index should create");
        assert!(
            sqlite_object_exists(&conn, "table", "query_logs_search_docsize")
                .expect("docsize probe should run"),
            "旧结构应带 docsize 影子表"
        );

        init_schema(&conn).expect("schema should migrate");

        assert!(
            !sqlite_object_exists(&conn, "table", "query_logs_search_docsize")
                .expect("docsize probe should run"),
            "迁移后不应再有 docsize 影子表"
        );
        let matched: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM query_logs_search WHERE domain LIKE '%example%'",
                [],
                |row| row.get(0),
            )
            .expect("search should still work");
        assert_eq!(matched, 1, "迁移后搜索应仍能命中");

        // 再跑一次不应重复重建（幂等）
        init_schema(&conn).expect("schema should stay idempotent");
        assert!(
            !sqlite_object_exists(&conn, "table", "query_logs_search_docsize")
                .expect("docsize probe should run")
        );
    }

    /// 滚动清理会在 FTS 里留下 tombstone，清理后必须完整压缩倒排段。
    /// 除了搜索正确性，也守住删除记录确实被回收，避免再次退化成空转 merge。
    #[test]
    fn pruning_expired_logs_keeps_search_index_consistent() {
        let db = Database::open_in_memory().expect("db should open");
        let stale = unix_now().saturating_sub(48 * 3600);
        let stale_entries: Vec<_> = (0..2_000)
            .map(|i| {
                (
                    sample_query_log(&format!(
                        "stale-{i:05}-unique-search-payload-{i:05}.example.org"
                    )),
                    false,
                )
            })
            .collect();
        db.insert_query_logs(&stale_entries)
            .expect("stale logs should insert");
        {
            // 时间戳由写入路径生成，这里改写成过期时间以便触发清理。
            // 只动 timestamp 不会触发搜索索引的 UPDATE 触发器。
            let conn = db.lock().expect("db should lock");
            conn.execute(
                "UPDATE query_logs SET timestamp = ?1",
                params![stale as i64],
            )
            .expect("timestamps should age");
        }
        // 这批在保留窗口内，清理后必须完好
        db.insert_query_logs(&[(sample_query_log("fresh.example.org"), false)])
            .expect("fresh log should insert");
        {
            let conn = db.lock().expect("db should lock");
            optimize_query_log_search(&conn).expect("baseline FTS should optimize");
        }

        db.prune_expired(1, 0, 1).expect("prune should succeed");

        let conn = db.lock().expect("db should lock");
        let remaining: i64 = conn
            .query_row("SELECT COUNT(*) FROM query_logs", [], |row| row.get(0))
            .expect("remaining rows should read");
        assert_eq!(remaining, 1, "只应保留窗口内的那条日志");
        let stale_hits: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM query_logs_search WHERE domain LIKE '%stale%'",
                [],
                |row| row.get(0),
            )
            .expect("search should run");
        assert_eq!(stale_hits, 0, "已删除的日志不应再被搜索命中");
        let fresh_hits: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM query_logs_search WHERE domain LIKE '%fresh%'",
                [],
                |row| row.get(0),
            )
            .expect("search should run");
        assert_eq!(fresh_hits, 1, "保留的日志仍应可被搜索命中");
        let segments: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT segid) FROM query_logs_search_idx",
                [],
                |row| row.get(0),
            )
            .expect("search segments should count");
        assert_eq!(segments, 1, "optimize 后搜索索引应只剩一个段");
    }

    #[test]
    fn migrates_existing_query_log_table_before_creating_new_indexes() {
        let conn = Connection::open_in_memory().expect("db should open");
        conn.execute_batch(
            "
            CREATE TABLE query_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                domain TEXT NOT NULL,
                client_ip TEXT,
                blocked INTEGER NOT NULL DEFAULT 0,
                forwarded INTEGER NOT NULL DEFAULT 0,
                failed INTEGER NOT NULL DEFAULT 0,
                error TEXT
            );
            ",
        )
        .expect("old table should create");

        init_schema(&conn).expect("schema should migrate");

        let upstream_server: String = conn
            .query_row(
                "SELECT name FROM pragma_table_info('query_logs') WHERE name = 'upstream_server'",
                [],
                |row| row.get(0),
            )
            .expect("upstream_server column should exist");
        let search_table: String = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'query_logs_search'",
                [],
                |row| row.get(0),
            )
            .expect("query log search table should exist");
        let query_type: String = conn
            .query_row(
                "SELECT name FROM pragma_table_info('query_logs') WHERE name = 'query_type'",
                [],
                |row| row.get(0),
            )
            .expect("query_type column should exist");
        let response_source: String = conn
            .query_row(
                "SELECT name FROM pragma_table_info('query_logs') WHERE name = 'response_source'",
                [],
                |row| row.get(0),
            )
            .expect("response_source column should exist");
        let processing_duration_ms: String = conn
            .query_row(
                "SELECT name FROM pragma_table_info('query_logs') WHERE name = 'processing_duration_ms'",
                [],
                |row| row.get(0),
            )
            .expect("processing_duration_ms column should exist");
        let response_answers: String = conn
            .query_row(
                "SELECT name FROM pragma_table_info('query_logs') WHERE name = 'response_answers'",
                [],
                |row| row.get(0),
            )
            .expect("response_answers column should exist");
        let client_stats_table: String = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'query_log_client_stats'",
                [],
                |row| row.get(0),
            )
            .expect("client stats table should exist");
        let blocklist_stats_table: String = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'query_log_blocklist_stats'",
                [],
                |row| row.get(0),
            )
            .expect("blocklist stats table should exist");

        assert_eq!(upstream_server, "upstream_server");
        assert_eq!(search_table, "query_logs_search");
        assert_eq!(query_type, "query_type");
        assert_eq!(response_source, "response_source");
        assert_eq!(processing_duration_ms, "processing_duration_ms");
        assert_eq!(response_answers, "response_answers");
        assert_eq!(client_stats_table, "query_log_client_stats");
        assert_eq!(blocklist_stats_table, "query_log_blocklist_stats");
    }

    #[test]
    fn backfills_query_log_stats_for_existing_rows() {
        let conn = Connection::open_in_memory().expect("db should open");
        conn.execute_batch(
            "
            CREATE TABLE query_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp INTEGER NOT NULL,
                domain TEXT NOT NULL,
                client_ip TEXT,
                blocked INTEGER NOT NULL DEFAULT 0,
                forwarded INTEGER NOT NULL DEFAULT 0,
                failed INTEGER NOT NULL DEFAULT 0,
                upstream_server TEXT,
                upstream_duration_ms INTEGER,
                error TEXT
            );

            INSERT INTO query_logs (
                timestamp,
                domain,
                client_ip,
                blocked,
                forwarded,
                failed,
                upstream_server,
                upstream_duration_ms,
                error
            ) VALUES
                (120, 'ads.example.org', '192.168.1.2', 1, 0, 0, NULL, NULL, NULL),
                (121, 'www.example.org', '192.168.1.3', 0, 1, 0, '223.5.5.5:53', 24, NULL);
            ",
        )
        .expect("old logs should create");

        init_schema(&conn).expect("schema should initialize and backfill stats");

        let (queries, blocked, forwarded): (u64, u64, u64) = conn
            .query_row(
                "SELECT queries, blocked, forwarded
                 FROM query_log_minute_stats
                 WHERE minute = 2",
                [],
                |row| Ok((read_u64(row, 0)?, read_u64(row, 1)?, read_u64(row, 2)?)),
            )
            .expect("minute stats should backfill");
        let ads_blocked = conn
            .query_row(
                "SELECT blocked
                 FROM query_log_domain_stats
                 WHERE minute = 2 AND domain = 'ads.example.org'",
                [],
                |row| read_u64(row, 0),
            )
            .expect("domain stats should backfill");
        let latency_total = conn
            .query_row(
                "SELECT latency_total_ms
                 FROM query_log_upstream_stats
                 WHERE minute = 2 AND upstream_server = '223.5.5.5:53'",
                [],
                |row| read_u64(row, 0),
            )
            .expect("upstream stats should backfill");
        let client_queries = conn
            .query_row(
                "SELECT SUM(queries)
                 FROM query_log_client_stats
                 WHERE client_ip IN ('192.168.1.2', '192.168.1.3')",
                [],
                |row| read_u64(row, 0),
            )
            .expect("client stats should backfill");
        let unknown_blocklist_hits = conn
            .query_row(
                "SELECT hits
                 FROM query_log_blocklist_stats
                 WHERE minute = 2 AND rule_source = '未知来源'",
                [],
                |row| read_u64(row, 0),
            )
            .expect("blocklist stats should backfill");
        let dashboard_total = conn
            .query_row(
                "SELECT queries, blocked, forwarded
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'total' AND value = ''",
                [],
                |row| Ok((read_u64(row, 0)?, read_u64(row, 1)?, read_u64(row, 2)?)),
            )
            .expect("dashboard lifetime total should backfill");
        let dashboard_domain = conn
            .query_row(
                "SELECT blocked
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'domain' AND value = 'ads.example.org'",
                [],
                |row| read_u64(row, 0),
            )
            .expect("dashboard domain summary should backfill");
        let hourly_total = conn
            .query_row(
                "SELECT queries, blocked, forwarded
                 FROM statistics_hourly
                 WHERE hour = 0 AND dimension = 'total' AND value = ''",
                [],
                |row| Ok((read_u64(row, 0)?, read_u64(row, 1)?, read_u64(row, 2)?)),
            )
            .expect("hourly total should migrate");
        let hourly_domain = conn
            .query_row(
                "SELECT blocked
                 FROM statistics_hourly
                 WHERE hour = 0 AND dimension = 'domain' AND value = 'ads.example.org'",
                [],
                |row| read_u64(row, 0),
            )
            .expect("hourly domain should migrate");

        assert_eq!(queries, 2);
        assert_eq!(blocked, 1);
        assert_eq!(forwarded, 1);
        assert_eq!(ads_blocked, 1);
        assert_eq!(latency_total, 24);
        assert_eq!(client_queries, 2);
        assert_eq!(unknown_blocklist_hits, 1);
        assert_eq!(dashboard_total, (2, 1, 1));
        assert_eq!(dashboard_domain, 1);
        assert_eq!(hourly_total, (2, 1, 1));
        assert_eq!(hourly_domain, 1);
    }

    #[test]
    fn file_database_reads_log_stats_with_short_lived_connections() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let storage_dir = std::env::temp_dir().join(format!(
            "dnsblackhole-database-test-{}-{unique}",
            std::process::id()
        ));

        fs::create_dir_all(&storage_dir).expect("test storage directory should create");
        let database =
            std::sync::Arc::new(Database::open(&storage_dir).expect("file database should open"));

        assert!(database.read_path.is_some());
        let stats = database
            .log_stats(6)
            .expect("parallel log stats should load");
        assert_eq!(stats.queries, 0);
        assert_eq!(stats.blocked, 0);

        drop(database);
        fs::remove_dir_all(storage_dir).expect("test storage directory should remove");
    }

    #[test]
    #[ignore = "性能测试：创建文件数据库并重复打开只读连接"]
    fn measures_short_lived_dashboard_read_connections() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let storage_dir = std::env::temp_dir().join(format!(
            "dnsblackhole-dashboard-read-bench-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&storage_dir).expect("test storage directory should create");
        let database = Database::open(&storage_dir).expect("file database should open");
        let entries = (0..30_000)
            .map(|index| {
                let mut entry = sample_query_log(&format!("dashboard-{index}.example"));
                entry.blocked = index % 4 == 0;
                entry.forwarded = !entry.blocked;
                (entry, false)
            })
            .collect::<Vec<_>>();
        database
            .insert_query_logs(&entries)
            .expect("dashboard fixture should save");
        let path = database
            .read_path
            .as_deref()
            .expect("file database should expose read path");

        const OPEN_RUNS: usize = 30;
        let mut open_ms = Vec::with_capacity(OPEN_RUNS);
        for _ in 0..OPEN_RUNS {
            let started = Instant::now();
            let connections = (0..READ_CONNECTION_POOL_SIZE)
                .map(|_| open_read_connection(path))
                .collect::<Result<Vec<_>, _>>()
                .expect("read connections should open");
            open_ms.push(started.elapsed().as_secs_f64() * 1_000.0);
            drop(connections);
        }

        const STATS_RUNS: usize = 20;
        let mut stats_ms = Vec::with_capacity(STATS_RUNS);
        for _ in 0..STATS_RUNS {
            let started = Instant::now();
            let stats = database
                .log_stats(24)
                .expect("dashboard statistics should load");
            assert_eq!(stats.queries, 30_000);
            stats_ms.push(started.elapsed().as_secs_f64() * 1_000.0);
        }
        let percentile = |values: &mut Vec<f64>, numerator: usize| {
            values.sort_by(f64::total_cmp);
            let index = (values.len() * numerator).div_ceil(100).saturating_sub(1);
            values[index]
        };
        let open_p50 = percentile(&mut open_ms.clone(), 50);
        let open_p95 = percentile(&mut open_ms, 95);
        let stats_p50 = percentile(&mut stats_ms.clone(), 50);
        let stats_p95 = percentile(&mut stats_ms, 95);
        assert!(open_p95 < 500.0);
        assert!(stats_p95 < 2_000.0);

        eprintln!("four short-lived read connections: P50 {open_p50:.2} ms, P95 {open_p95:.2} ms");
        eprintln!("dashboard statistics: P50 {stats_p50:.2} ms, P95 {stats_p95:.2} ms");

        drop(database);
        fs::remove_dir_all(storage_dir).expect("test storage directory should remove");
    }

    #[test]
    fn repeated_file_reads_do_not_require_restart_to_truncate_wal() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let storage_dir = std::env::temp_dir().join(format!(
            "dnsblackhole-read-checkpoint-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&storage_dir).expect("test storage directory should create");
        let database = Database::open(&storage_dir).expect("file database should open");
        let wal_path = database.wal_path.clone().expect("WAL path should exist");

        for _ in 0..8 {
            database.log_stats(24).expect("log stats should load");
            database
                .query_logs(24, "all", "", 1, 20)
                .expect("query logs should load");
        }

        let conn = database.lock().expect("database should lock");
        conn.execute_batch(
            "
            CREATE TABLE wal_lifetime_test (value BLOB NOT NULL);
            WITH RECURSIVE sequence(value) AS (
                SELECT 1
                UNION ALL
                SELECT value + 1 FROM sequence WHERE value < 100
            )
            INSERT INTO wal_lifetime_test (value)
            SELECT zeroblob(2048) FROM sequence;
            ",
        )
        .expect("WAL test data should write");
        assert!(fs::metadata(&wal_path).expect("WAL should exist").len() > 0);

        assert!(
            database
                .checkpoint_and_truncate_wal(&conn)
                .expect("checkpoint should succeed without restarting")
                .completed()
        );
        assert!(
            fs::metadata(&wal_path)
                .expect("truncated WAL should remain accessible")
                .len()
                <= WAL_JOURNAL_SIZE_LIMIT_BYTES
        );
        drop(conn);
        drop(database);
        fs::remove_dir_all(storage_dir).expect("test storage directory should remove");
    }

    #[test]
    fn oversized_wal_is_automatically_truncated_by_normal_writes() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let storage_dir = std::env::temp_dir().join(format!(
            "dnsblackhole-wal-maintenance-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&storage_dir).expect("test storage directory should create");
        let database =
            std::sync::Arc::new(Database::open(&storage_dir).expect("file database should open"));
        let wal_path = database.wal_path.clone().expect("WAL path should exist");

        {
            let conn = database.lock().expect("database should lock");
            conn.execute_batch(&format!(
                "CREATE TABLE wal_maintenance_test (value BLOB NOT NULL);
                 INSERT INTO wal_maintenance_test VALUES (zeroblob({}));",
                WAL_TRUNCATE_THRESHOLD_BYTES + 1024 * 1024
            ))
            .expect("oversized WAL test data should write");
        }
        assert!(
            fs::metadata(&wal_path)
                .expect("oversized WAL should exist")
                .len()
                > WAL_TRUNCATE_THRESHOLD_BYTES
        );

        let reader_database = std::sync::Arc::clone(&database);
        let reader_ready = std::sync::Arc::new(std::sync::Barrier::new(2));
        let reader_barrier = std::sync::Arc::clone(&reader_ready);
        let reader = std::thread::spawn(move || {
            let _read_guard = reader_database
                .read_gate
                .read()
                .expect("read gate should lock");
            let path = reader_database
                .read_path
                .as_ref()
                .expect("read path should exist");
            let conn = open_read_connection(path).expect("read connection should open");
            conn.execute_batch("BEGIN")
                .expect("read transaction should begin");
            conn.query_row("SELECT COUNT(*) FROM query_logs", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("read snapshot should establish");
            reader_barrier.wait();
            std::thread::sleep(Duration::from_millis(100));
            conn.execute_batch("COMMIT")
                .expect("read transaction should finish");
        });
        reader_ready.wait();

        database.last_wal_maintenance_at.store(0, Ordering::Relaxed);
        database
            .insert_query_events(&[QueryPersistenceEntry {
                entry: QueryLogEntry {
                    domain: "maintenance.example.com".into(),
                    query_type: 1,
                    query_class: 1,
                    transport: "udp".into(),
                    response_source: "upstream".into(),
                    response: None,
                    client_ip: Some("192.168.1.1".into()),
                    blocked: false,
                    forwarded: true,
                    failed: false,
                    upstream_server: Some("1.1.1.1:53".into()),
                    upstream_duration_ms: Some(10),
                    processing_duration_ms: 1.0,
                    error: None,
                    matched_rule: None,
                    rule_source: None,
                    rule_type: None,
                    important_overrode: false,
                    allowlist_rule: None,
                    traffic: TrafficTotals::default(),
                    cache_outcome: CacheLookupOutcome::NotChecked,
                },
                anonymize_client_ip: false,
                persist_log: true,
                persist_statistics: true,
                traffic_only: false,
            }])
            .expect("normal write should run WAL maintenance");
        reader.join().expect("concurrent reader should finish");

        assert!(
            fs::metadata(&wal_path)
                .expect("truncated WAL should remain accessible")
                .len()
                <= WAL_JOURNAL_SIZE_LIMIT_BYTES
        );
        drop(database);
        fs::remove_dir_all(storage_dir).expect("test storage directory should remove");
    }

    #[test]
    fn vacuum_preserves_data_and_keeps_database_writable() {
        let db = Database::open_in_memory().expect("db should open");
        let config = AppConfig {
            query_log_retention_hours: 24,
            ..AppConfig::default()
        };
        db.save_config(&config).expect("config should save");

        let sample = |domain: &str| QueryLogEntry {
            domain: domain.into(),
            query_type: 1,
            query_class: 1,
            transport: "udp".into(),
            response_source: "upstream".into(),
            response: None,
            client_ip: Some("192.168.1.1".into()),
            blocked: false,
            forwarded: true,
            failed: false,
            upstream_server: Some("1.1.1.1:53".into()),
            upstream_duration_ms: Some(10),
            processing_duration_ms: 1.0,
            error: None,
            matched_rule: None,
            rule_source: None,
            rule_type: None,
            important_overrode: false,
            allowlist_rule: None,
            traffic: TrafficTotals::default(),
            cache_outcome: CacheLookupOutcome::NotChecked,
        };

        db.insert_query_logs(&[(sample("a.example.com"), true)])
            .expect("query log should save");

        db.vacuum().expect("vacuum should succeed");

        // VACUUM 后配置与日志仍完整
        let stored = db
            .load_config()
            .expect("config should load")
            .expect("config should exist");
        assert_eq!(stored.query_log_retention_hours, 24);
        assert_eq!(
            db.query_logs(24, "all", "", 1, 20)
                .expect("logs should load")
                .total,
            1
        );
        assert_eq!(
            db.query_logs(24, "all", "a.example", 1, 20)
                .expect("search index should load after vacuum")
                .total,
            1
        );

        // VACUUM 后库仍可继续写入
        db.insert_query_logs(&[(sample("b.example.com"), true)])
            .expect("query log should save after vacuum");
        assert_eq!(
            db.query_logs(24, "all", "", 1, 20)
                .expect("logs should load")
                .total,
            2
        );
    }

    #[test]
    fn freelist_bloat_threshold_requires_size_and_ratio() {
        let page_size = 4096;
        let big_pages = (VACUUM_FREELIST_MIN_BYTES / page_size as u64) as i64 + 16;
        // 绝对量和占比都达标 → 压缩
        assert!(freelist_is_bloated(big_pages, big_pages + 64, page_size));
        // 占比高但绝对量太小 → 不压缩
        assert!(!freelist_is_bloated(100, 120, page_size));
        // 绝对量大但占比太低 → 不压缩
        assert!(!freelist_is_bloated(big_pages, big_pages * 8, page_size));
        // 空库或异常值 → 不压缩
        assert!(!freelist_is_bloated(0, 0, page_size));
    }

    #[test]
    fn checkpoint_truncates_wal_file() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let storage_dir = std::env::temp_dir().join(format!(
            "dnsblackhole-wal-test-{}-{unique}",
            std::process::id()
        ));
        let database_path = storage_dir.join("test.sqlite3");
        let wal_path = wal_path_for_database(&database_path);

        fs::create_dir_all(&storage_dir).expect("test storage directory should create");
        let conn = Connection::open(&database_path).expect("test database should open");
        configure_connection(&conn).expect("test database should configure");
        conn.execute_batch(
            "
            CREATE TABLE wal_test (value BLOB NOT NULL);
            WITH RECURSIVE sequence(value) AS (
                SELECT 1
                UNION ALL
                SELECT value + 1 FROM sequence WHERE value < 100
            )
            INSERT INTO wal_test (value) SELECT zeroblob(2048) FROM sequence;
            ",
        )
        .expect("test WAL should receive data");
        assert!(
            fs::metadata(&wal_path)
                .expect("test WAL should exist")
                .len()
                > 0
        );

        assert!(
            run_checkpoint_and_truncate(&conn, DATABASE_BUSY_TIMEOUT)
                .expect("test WAL should checkpoint")
                .completed()
        );
        assert_eq!(
            fs::metadata(&wal_path)
                .expect("truncated WAL should remain accessible")
                .len(),
            0
        );

        drop(conn);
        fs::remove_dir_all(storage_dir).expect("test storage directory should remove");
    }

    #[test]
    fn checkpoint_waits_for_a_transient_reader() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time should be valid")
            .as_nanos();
        let storage_dir = std::env::temp_dir().join(format!(
            "dnsblackhole-wal-reader-test-{}-{unique}",
            std::process::id()
        ));
        let database_path = storage_dir.join("test.sqlite3");
        let wal_path = wal_path_for_database(&database_path);
        fs::create_dir_all(&storage_dir).expect("test storage directory should create");

        let writer = Connection::open(&database_path).expect("writer should open");
        configure_connection(&writer).expect("writer should configure");
        writer
            .execute_batch(
                "CREATE TABLE wal_reader_test(value INTEGER NOT NULL);
                 INSERT INTO wal_reader_test VALUES (1);",
            )
            .expect("initial data should write");

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let reader_path = database_path.clone();
        let reader_barrier = std::sync::Arc::clone(&barrier);
        let reader = std::thread::spawn(move || {
            let conn = Connection::open_with_flags(
                reader_path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .expect("reader should open");
            conn.execute_batch("BEGIN")
                .expect("read transaction should begin");
            conn.query_row("SELECT COUNT(*) FROM wal_reader_test", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("reader should establish snapshot");
            reader_barrier.wait();
            std::thread::sleep(Duration::from_millis(100));
            conn.execute_batch("COMMIT")
                .expect("read transaction should finish");
        });

        barrier.wait();
        writer
            .execute("INSERT INTO wal_reader_test VALUES (2)", [])
            .expect("new WAL frame should write");
        assert!(
            run_checkpoint_and_truncate(&writer, DATABASE_BUSY_TIMEOUT)
                .expect("checkpoint should wait for reader")
                .completed()
        );
        reader.join().expect("reader thread should finish");
        assert_eq!(
            fs::metadata(&wal_path)
                .expect("truncated WAL should remain accessible")
                .len(),
            0
        );

        drop(writer);
        fs::remove_dir_all(storage_dir).expect("test storage directory should remove");
    }
}

#[cfg(test)]
mod insight_tests {
    use super::*;
    #[test]
    fn client_window_groups_masked_addresses_before_limiting_and_preserves_large_bytes() {
        let db = Database::open_in_memory().unwrap();
        let now = unix_now() / 3600;
        {
            let conn = db.lock().unwrap();
            for (ip, age, count) in [
                ("192.168.1.5", 0, 3),
                ("192.168.1.8", 1, 5),
                ("192.168.2.7", 0, 2),
                ("192.168.2.7", 8, 10),
            ] {
                conn.execute("INSERT INTO statistics_hourly(hour,dimension,value,queries,blocked,client_bytes_in,client_bytes_out,upstream_bytes_in,cache_saved_bytes) VALUES(?1,'client',?2,?3,1,9007199254740993,7,100,50)",params![(now-age) as i64,ip,count]).unwrap();
            }
        }
        let (count, rows) = db.client_counts_window(3, false, true, 1).unwrap();
        assert_eq!(count, 2);
        assert_eq!(rows.len(), 1);
        let r = &rows[0];
        assert_eq!(r.ip, "192.168.1.0");
        assert_eq!(
            (
                r.queries,
                r.blocked,
                r.client_bytes,
                r.upstream_bytes,
                r.cache_saved_bytes
            ),
            (8, 2, 18014398509482000, 200, 100)
        );
        let (_, rows) = db.client_counts_window(0, false, false, 500).unwrap();
        assert_eq!(rows[0].queries, 12);
        let (count, empty) = db.client_counts_window(3, false, true, 0).unwrap();
        assert_eq!(count, 2);
        assert!(empty.is_empty());
    }
}
