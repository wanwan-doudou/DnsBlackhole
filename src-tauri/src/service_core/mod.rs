#![cfg_attr(
    all(
        feature = "desktop",
        not(feature = "system-service"),
        any(target_os = "linux", target_os = "macos")
    ),
    allow(dead_code)
)]

//! DNS 服务核心：配置、运行状态、日志统计与后台任务。
//! 不依赖任何 Tauri 窗口能力；Windows 和 macOS 由系统后台服务承载。

mod config_ops;
mod filter_ops;
mod filter_tasks;
mod health;
mod insights;
mod query_ops;
mod runtime_ops;

pub(crate) use config_ops::*;
#[cfg(any(test, windows, target_os = "macos", feature = "system-service"))]
pub(crate) use filter_ops::*;
pub(crate) use health::*;
pub(crate) use insights::*;
#[cfg(any(test, windows, target_os = "macos", feature = "system-service"))]
pub(crate) use query_ops::*;
pub(crate) use runtime_ops::*;

use std::{
    collections::VecDeque,
    net::IpAddr,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    config::{self, AppConfig},
    database::{Database, LogStats, QueryLogPage, QueryLogQuery},
    dns::{
        self, DnsDiagnosticReport, DnsServer, DnsStats, FilterRuntime, RuleLoadSource, RuleSummary,
        RuntimeStatus, apply_cache_stats, build_filter_runtime_with_rules, clear_rule_cache,
        current_filter_runtime, load_or_compile_rules, replace_filter_runtime,
    },
    filters,
};

const LOG_STATS_CACHE_SECONDS: u64 = 15;
const LOG_PRUNE_INTERVAL_SECONDS: u64 = 60 * 60;
const DATABASE_MAINTENANCE_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const FILTER_AUTO_UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const FILTER_AUTO_UPDATE_MIN_BACKOFF_SECONDS: u64 = 5 * 60;
const FILTER_AUTO_UPDATE_MAX_BACKOFF_SECONDS: u64 = 6 * 3600;

pub(crate) struct AppState {
    ptr_cache: dns::PtrCache,
    config: Mutex<AppConfig>,
    // 仅在运行时热替换/重启应用成功后推进，避免并发 get_config 读到随后可能回滚的未提交配置。
    committed_config: Mutex<AppConfig>,
    server: Mutex<Option<DnsServer>>,
    effective_summary: Mutex<RuleSummary>,
    stats: Arc<Mutex<DnsStats>>,
    pub(crate) database: Arc<Database>,
    pub(crate) default_data_dir: PathBuf,
    pub(crate) data_dir: PathBuf,
    log_stats_cache: Mutex<Option<CachedLogStats>>,
    last_prune_at: Mutex<u64>,
    last_error: Mutex<Option<String>>,
    // 手动更新与自动更新共用，避免并发下载清单互相踩踏
    filter_update_lock: Mutex<()>,
    filter_updates: Mutex<filter_tasks::FilterUpdates>,
    config_revision: AtomicU64,
    filter_update_cancel: AtomicBool,
    protection_paused_until: Arc<AtomicU64>,
    // 启停、配置保存和规则热替换串行执行，避免后台初始化与用户操作互相覆盖
    pub(crate) runtime_update_lock: Mutex<()>,
    // Web 管理认证的凭据缓存、会话表与登录限速。CLI 走 RPC 改密码时也要能清进程内的会话，
    // 所以挂在这里而不是只放在 web_admin 的局部状态里。
    #[cfg(any(
        all(feature = "web-admin", target_os = "linux"),
        all(test, feature = "web-admin")
    ))]
    pub(crate) web_auth: crate::web_auth::WebAuthState,
}

#[derive(Debug, Clone)]
struct CachedLogStats {
    retention_hours: u32,
    created_at: u64,
    stats: LogStats,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FilterUpdateResult {
    #[serde(default)]
    pub(crate) task_id: Option<String>,
    // 旧服务没有提交凭据，保守按未确认处理，绝不凭成功返回丢弃草稿。
    #[serde(default)]
    pub(crate) config_committed: bool,
    pub(crate) status: RuntimeStatus,
    pub(crate) updated: usize,
    pub(crate) failed: usize,
    pub(crate) cancelled: usize,
    pub(crate) message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(crate) struct FilterUpdateProgressState {
    pub(crate) running: bool,
    pub(crate) total: usize,
    pub(crate) completed: usize,
    pub(crate) updated: usize,
    pub(crate) failed: usize,
    pub(crate) cancel_requested: bool,
    /// 当前运行中的手动清单更新任务 ID（自动更新或旧版调用方为 None）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) task_id: Option<String>,
    /// 当前任务是否已完成配置提交（save_config_blocking 已成功落盘）。
    #[serde(default)]
    pub(crate) config_committed: bool,
    /// 最近一次结束的手动清单更新任务 ID，供前端在超时/断连后确认归属与提交结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_finished_task_id: Option<String>,
    /// 最近一次结束任务是否已提交配置。
    #[serde(default)]
    pub(crate) last_finished_config_committed: bool,
    /// 最近一次结束任务是否正常结束（含用户取消），而非提交/下载/发布异常中断。
    #[serde(default)]
    pub(crate) last_finished_succeeded: bool,
    #[serde(default)]
    pub(crate) recent_tasks: VecDeque<FilterUpdateTask>,
    /// 仅在服务端已原子作废未送达请求的登记凭据时返回。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) closed_task_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FilterTaskPhase {
    Queued,
    Running,
    Finished,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FilterUpdateTask {
    pub(crate) task_id: String,
    pub(crate) phase: FilterTaskPhase,
    pub(crate) cancel_requested: bool,
    pub(crate) config_committed: bool,
    pub(crate) succeeded: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct FilterCacheClearResult {
    pub(crate) status: RuntimeStatus,
    pub(crate) removed_files: usize,
    pub(crate) removed_bytes: u64,
    pub(crate) message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct QueryLogRuleActionResult {
    pub(crate) status: RuntimeStatus,
    pub(crate) config: AppConfig,
    pub(crate) changed: bool,
    pub(crate) message: String,
}

#[derive(Clone)]
enum FilterUpdateScope {
    ManualAll,
    /// 手动更新列表里选定的清单，其余清单保持原样。
    ManualOnly(Vec<String>),
    AutomaticDueAt(u64),
}

struct ConfigUpdateGuard<'a> {
    _runtime: std::sync::MutexGuard<'a, ()>,
    #[cfg(windows)]
    _system_dns: std::sync::MutexGuard<'static, ()>,
    #[cfg(all(feature = "system-service", target_os = "linux"))]
    system_dns: crate::privileged_bridge::linux_system_dns::SystemDnsGuard,
}

impl ConfigUpdateGuard<'_> {
    fn validate(&self, state: &AppState, config: &AppConfig) -> Result<(), String> {
        #[cfg(windows)]
        crate::privileged_bridge::windows_system_dns::validate_managed_config(
            &state.default_data_dir,
            config,
        )?;
        #[cfg(all(feature = "system-service", target_os = "linux"))]
        crate::privileged_bridge::linux_system_dns::validate_managed_config(
            &self.system_dns,
            &state.default_data_dir,
            config,
        )?;
        #[cfg(target_os = "macos")]
        crate::privileged_bridge::macos_system_dns::validate_managed_config(
            &state.default_data_dir,
            config,
        )?;
        #[cfg(not(any(
            windows,
            target_os = "macos",
            all(feature = "system-service", target_os = "linux")
        )))]
        let _ = (state, config);
        Ok(())
    }
}

impl AppState {
    fn lock_config_update(&self) -> Result<ConfigUpdateGuard<'_>, String> {
        // Linux 接管事务也按系统 DNS 锁、运行锁的顺序切换监听端口。
        #[cfg(all(feature = "system-service", target_os = "linux"))]
        let system_dns = crate::privileged_bridge::linux_system_dns::lock_operations()?;
        Ok(ConfigUpdateGuard {
            _runtime: self
                .runtime_update_lock
                .lock()
                .map_err(|_| "DNS 运行状态更新任务异常".to_string())?,
            #[cfg(windows)]
            _system_dns: crate::privileged_bridge::windows_system_dns::lock_operations()?,
            #[cfg(all(feature = "system-service", target_os = "linux"))]
            system_dns,
        })
    }

    pub(crate) fn new(
        config: AppConfig,
        database: Arc<Database>,
        default_data_dir: PathBuf,
        data_dir: PathBuf,
    ) -> Self {
        let effective_summary = configured_rule_summary(&config);
        let security_event_retention_hours = config.security_event_retention_hours;
        let stats = DnsStats {
            anonymize_client_ip: config.anonymize_client_ip,
            ..DnsStats::default()
        };
        let state = Self {
            ptr_cache: Default::default(),
            committed_config: Mutex::new(config.clone()),
            config: Mutex::new(config),
            server: Mutex::new(None),
            effective_summary: Mutex::new(effective_summary),
            stats: Arc::new(Mutex::new(stats)),
            database,
            default_data_dir,
            data_dir,
            log_stats_cache: Mutex::new(None),
            last_prune_at: Mutex::new(0),
            last_error: Mutex::new(None),
            filter_update_lock: Mutex::new(()),
            filter_updates: Mutex::default(),
            config_revision: AtomicU64::new(0),
            filter_update_cancel: AtomicBool::new(false),
            protection_paused_until: Arc::new(AtomicU64::new(0)),
            runtime_update_lock: Mutex::new(()),
            #[cfg(any(
                all(feature = "web-admin", target_os = "linux"),
                all(test, feature = "web-admin")
            ))]
            web_auth: crate::web_auth::WebAuthState::new(),
        };
        // 界面读的是内存队列，而 DNS 可能因为端口被占或配置有误起不来。
        // 启动即回填，别让「安全防护」页在 DNS 停止时看不到任何历史事件。
        dns::security_events::restore_persisted_security_events(
            &state.stats,
            &state.database,
            security_event_retention_hours,
        );
        state
    }

    /// 记录一条 Web 管理认证的安全事件：并入内存队列后立刻落盘。
    ///
    /// 不走 DNS 的写入队列——那条队列只在 DNS 运行时存在，而登录与改密码事件在
    /// DNS 停止时同样必须留痕。`protocol` 统一记 `tcp`（HTTP 就是跑在 TCP 上），
    /// 界面对 `web_auth_*` 事件不显示协议列。
    #[cfg(any(
        all(feature = "web-admin", target_os = "linux"),
        all(test, feature = "web-admin")
    ))]
    pub(crate) fn record_web_admin_security_event(
        &self,
        event_type: dns::SecurityEventType,
        client_ip: String,
        reason: String,
    ) {
        let mut increment = match self.stats.lock() {
            Ok(mut stats) => dns::append_security_event(
                &mut stats,
                event_type,
                dns::DnsTransport::Tcp,
                client_ip,
                reason,
            ),
            Err(_) => return,
        };
        // append_security_event 返回的是内存队列里的累计值，而落盘走的是
        // `count = count + excluded.count`。这里必须只报本次新增，否则连续 3 次
        // 登录失败会被记成 1+2+3=6。DNS 侧的 persist_security_event 同样如此。
        increment.count = 1;
        if let Err(error) = self
            .database
            .append_security_events(std::slice::from_ref(&increment))
        {
            eprintln!("记录 Web 管理安全事件失败：{error}");
        }
    }

    pub(crate) fn current_config(&self) -> Result<AppConfig, String> {
        self.config
            .lock()
            .map(|config| config.clone())
            .map_err(|_| "读取配置失败".into())
    }

    pub(crate) fn committed_config(&self) -> Result<AppConfig, String> {
        self.committed_config
            .lock()
            .map(|config| config.clone())
            .map_err(|_| "读取已提交配置失败".into())
    }

    pub(crate) fn commit_config(&self, config: AppConfig) -> Result<(), String> {
        let mut current = self
            .committed_config
            .lock()
            .map_err(|_| "写入已提交配置失败")?;
        *current = config;
        self.config_revision.fetch_add(1, Ordering::Release);
        Ok(())
    }

    fn replace_config(&self, config: AppConfig) -> Result<(), String> {
        let mut current = self.config.lock().map_err(|_| "写入配置失败")?;
        if current.anonymize_client_ip != config.anonymize_client_ip {
            self.stats
                .lock()
                .map_err(|_| "无法更新内存统计的客户端匿名化设置")?
                .set_client_anonymization(config.anonymize_client_ip);
        }
        *current = config;
        Ok(())
    }

    fn set_effective_summary(&self, summary: RuleSummary) -> Result<(), String> {
        let mut current_summary = self
            .effective_summary
            .lock()
            .map_err(|_| "写入规则摘要失败")?;
        *current_summary = summary;
        Ok(())
    }

    /// 取出当前生效的过滤运行时。持有它即可保活其中的编译结果。
    fn active_filter_runtime(&self) -> Option<Arc<FilterRuntime>> {
        let server = self.server.lock().ok()?;
        let server = server.as_ref()?;
        Some(current_filter_runtime(&server.filter_runtime_handle()))
    }

    pub(crate) fn start_current(&self) -> Result<RuleLoadSource, String> {
        let total_started = Instant::now();
        // 停止旧实例会连带释放它持有的编译结果；先保活一份，
        // 让规则没有变化时下面的加载可以直接复用内存而不必重新读盘。
        let retained_runtime = self.active_filter_runtime();
        let stop_started = Instant::now();
        self.stop_current()?;
        crate::performance::log_service("DNS 核心启动", "停止旧运行实例", stop_started);

        let config = self.current_config()?;
        let rules_started = Instant::now();
        let loaded_rules = load_or_compile_rules(&self.data_dir, &config);
        drop(retained_runtime);
        crate::performance::log_service("DNS 核心启动", "规则加载", rules_started);
        let source = loaded_rules.source;
        let filter_runtime_started = Instant::now();
        let filter_runtime = build_filter_runtime_with_rules(&config, loaded_rules.rules);
        crate::performance::log_service("DNS 核心启动", "过滤运行时构建", filter_runtime_started);
        let server_started = Instant::now();
        let server = DnsServer::start_with_filter_runtime(
            config,
            filter_runtime,
            Arc::clone(&self.stats),
            Arc::clone(&self.database),
            Arc::clone(&self.protection_paused_until),
        )?;
        crate::performance::log_service("DNS 核心启动", "DNS 服务实例", server_started);
        let summary = server.rule_summary();
        if let Err(error) = self.set_effective_summary(summary) {
            server.stop();
            return Err(error);
        }
        let mut current = match self.server.lock() {
            Ok(current) => current,
            Err(_) => {
                server.stop();
                return Err("更新 DNS 服务状态失败".into());
            }
        };
        *current = Some(server);
        self.set_error(None);
        crate::performance::log_service("DNS 核心启动", "总计", total_started);
        Ok(source)
    }

    pub(crate) fn stop_current(&self) -> Result<(), String> {
        let server = {
            let mut current = self.server.lock().map_err(|_| "读取 DNS 服务状态失败")?;
            current.take()
        };

        if let Some(server) = server {
            server.stop();
        }
        Ok(())
    }

    pub(crate) fn server_needs_start(&self) -> Result<bool, String> {
        let server = self
            .server
            .lock()
            .map_err(|_| "读取 DNS 服务状态失败".to_string())?;
        Ok(server.as_ref().is_none_or(DnsServer::has_finished_threads))
    }

    /// 规则类配置变更时热替换过滤状态，保留运行中的服务与 DNS 缓存。
    /// 返回 false 表示需要走完整重启路径。
    pub(crate) fn try_hot_swap(
        &self,
        previous: &AppConfig,
        config: &AppConfig,
    ) -> Result<bool, String> {
        if needs_dns_restart(previous, config) {
            return Ok(false);
        }

        let filter_runtime = {
            let server = self.server.lock().map_err(|_| "读取 DNS 服务状态失败")?;
            let Some(server) = server.as_ref() else {
                return Ok(false);
            };
            if server.has_finished_threads() {
                return Ok(false);
            }

            server.filter_runtime_handle()
        };
        // 规则编译可能较耗时，不占用 server 状态锁，避免状态查询和停止操作被长时间阻塞。
        let loaded_rules = load_or_compile_rules(&self.data_dir, config);
        let runtime = build_filter_runtime_with_rules(config, loaded_rules.rules);
        let summary = runtime.summary();
        replace_filter_runtime(&filter_runtime, runtime);
        self.set_effective_summary(summary)?;
        Ok(true)
    }

    /// 应用新配置：能热替换就热替换，否则重启 DNS 服务。
    /// 调用前需要先完成 replace_config。
    fn apply_config_change(&self, previous: &AppConfig, config: &AppConfig) -> Result<(), String> {
        if !config.enabled {
            self.stop_current()?;
            self.set_error(None);
            return Ok(());
        }

        if self.try_hot_swap(previous, config)? {
            self.set_error(None);
            return Ok(());
        }

        self.start_current().map(|_| ())
    }

    fn restore_config_after_failure(
        &self,
        previous: &AppConfig,
        was_running: bool,
        error: String,
    ) -> String {
        self.restore_config_after_failure_with(previous, was_running, error, Vec::new())
    }

    fn restore_config_after_failure_with(
        &self,
        previous: &AppConfig,
        was_running: bool,
        error: String,
        mut failures: Vec<String>,
    ) -> String {
        failures.extend(self.restore_config_and_runtime(previous, was_running));
        let message = if failures.is_empty() {
            format!("新配置应用失败：{error}；已恢复原配置及服务状态")
        } else {
            format!(
                "新配置应用失败：{error}；恢复也失败：{}",
                failures.join("；")
            )
        };
        self.set_error(Some(message.clone()));
        message
    }

    fn restore_config_and_runtime(&self, previous: &AppConfig, was_running: bool) -> Vec<String> {
        let mut failures = Vec::new();
        if let Err(error) = self.database.save_config(previous) {
            failures.push(error);
        }
        if let Err(error) = self.replace_config(previous.clone()) {
            failures.push(error);
        } else {
            let recovery = if was_running {
                self.start_current().map(|_| ())
            } else {
                self.stop_current()
                    .and_then(|()| self.set_effective_summary(configured_rule_summary(previous)))
            };
            if let Err(error) = recovery {
                failures.push(error);
            } else if let Err(error) = self.commit_config(previous.clone()) {
                failures.push(error);
            }
        }
        failures
    }

    pub(crate) fn set_error(&self, error: Option<String>) {
        if let Ok(mut current) = self.last_error.lock() {
            *current = error;
        }
    }

    pub(crate) fn status(&self, force_log_stats: bool) -> RuntimeStatus {
        self.status_with_log_stats(force_log_stats, true)
    }

    pub(crate) fn status_with_log_stats(
        &self,
        force_log_stats: bool,
        include_log_stats: bool,
    ) -> RuntimeStatus {
        self.status_with_log_stats_window(force_log_stats, include_log_stats, None)
    }

    pub(crate) fn status_with_log_stats_window(
        &self,
        force_log_stats: bool,
        include_log_stats: bool,
        statistics_hours: Option<u32>,
    ) -> RuntimeStatus {
        let total_started = Instant::now();
        let config = self.current_config().unwrap_or_default();
        let summary = self
            .effective_summary
            .lock()
            .map(|summary| summary.clone())
            .unwrap_or_default();
        let mut stats = self
            .stats
            .lock()
            .map(|stats| stats.clone())
            .unwrap_or_default();
        let mut log_stats_window_hours = None;
        let mut stats_source = None;
        let mut log_stats_error = None;
        let mut persisted_cache_counts: Option<(u64, u64)> = None;
        if config.statistics_enabled && include_log_stats {
            if force_log_stats
                && let Ok(server) = self.server.lock()
                && let Some(server) = server.as_ref()
            {
                let _ = server.flush_persisted();
            }
            let log_stats_started = Instant::now();
            let statistics_hours =
                resolve_statistics_hours(statistics_hours, config.statistics_retention_hours);
            match self.cached_log_stats(statistics_hours, force_log_stats) {
                Ok(log_stats) => {
                    log_stats_window_hours = Some(statistics_hours);
                    stats_source = Some("persisted".to_string());
                    stats.queries = log_stats.queries;
                    stats.blocked = log_stats.blocked;
                    stats.forwarded = log_stats.forwarded;
                    stats.failed = log_stats.failed;
                    stats.cache_hits = log_stats.cache_hits;
                    stats.cache_misses = log_stats.cache_misses;
                    persisted_cache_counts = Some((log_stats.cache_hits, log_stats.cache_misses));
                    stats.query_domains = log_stats.query_domains;
                    stats.blocked_domains = log_stats.blocked_domains;
                    stats.client_requests = log_stats.client_requests;
                    stats.client_blocked = log_stats.client_blocked;
                    stats.blocklist_hits = log_stats.blocklist_hits;
                    stats.traffic = log_stats.traffic;
                    stats.traffic_totals = log_stats.traffic_totals;
                    stats.domain_traffic = log_stats.domain_traffic;
                    stats.client_traffic = log_stats.client_traffic;
                    stats.upstream_requests = log_stats.upstream_requests;
                    stats.upstream_avg_latency = log_stats.upstream_avg_latency;
                    stats.dashboard_started_at = log_stats.dashboard_started_at;
                    stats.dashboard_ended_at = log_stats.dashboard_ended_at;
                }
                Err(error) => {
                    log_stats_error = Some(error.clone());
                    self.set_error(Some(error));
                }
            }
            if force_log_stats {
                crate::performance::log_service("首页数据", "查询日志统计", log_stats_started);
            }
        } else {
            stats_source = Some("runtime".to_string());
        }
        let error = self.last_error.lock().ok().and_then(|error| error.clone());
        let running = if let Ok(server) = self.server.lock() {
            if let Some(server) = server.as_ref() {
                apply_cache_stats(&mut stats, server.cache_stats());
                !server.has_finished_threads()
            } else {
                false
            }
        } else {
            false
        };
        if let Some((cache_hits, cache_misses)) = persisted_cache_counts {
            // 持久化统计开启时，概览的 cache_hits/cache_misses 与所选时间窗口对齐；
            // 同时保留 runtime_cache_hits/runtime_cache_misses 供 DNS 引擎页查看实时内存缓存。
            stats.cache_hits = cache_hits;
            stats.cache_misses = cache_misses;
        }

        let paused_until = active_pause_deadline(&self.protection_paused_until, unix_now());
        let mut status = dns::empty_status(&config, running, paused_until, summary, stats, error);
        status.log_stats_window_hours = log_stats_window_hours;
        status.stats_source = stats_source;
        status.log_stats_error = log_stats_error;
        if force_log_stats {
            crate::performance::log_service("首页数据", "状态快照总计", total_started);
        }
        status
    }

    fn cached_log_stats(
        &self,
        statistics_retention_hours: u32,
        force_refresh: bool,
    ) -> Result<LogStats, String> {
        let now = unix_now();
        let cached_stats = if force_refresh {
            None
        } else {
            self.log_stats_cache
                .lock()
                .map_err(|_| "读取日志统计缓存失败".to_string())?
                .clone()
        };
        if let Some(cached) = cached_stats
            && cached.retention_hours == statistics_retention_hours
            && now.saturating_sub(cached.created_at) < LOG_STATS_CACHE_SECONDS
        {
            return Ok(cached.stats);
        }

        let stats = self.database.log_stats(statistics_retention_hours)?;
        let mut cache = self
            .log_stats_cache
            .lock()
            .map_err(|_| "写入日志统计缓存失败".to_string())?;
        *cache = Some(CachedLogStats {
            retention_hours: statistics_retention_hours,
            created_at: now,
            stats: stats.clone(),
        });
        Ok(stats)
    }

    fn maintain_persisted_data_if_due(
        &self,
        query_log_retention_hours: u32,
        statistics_retention_hours: u32,
        security_event_retention_hours: u32,
        now: u64,
    ) -> Result<(), String> {
        let mut last_prune_at = self
            .last_prune_at
            .lock()
            .map_err(|_| "读取日志清理时间失败".to_string())?;
        if now.saturating_sub(*last_prune_at) < LOG_PRUNE_INTERVAL_SECONDS {
            return Ok(());
        }

        self.database.prune_expired(
            query_log_retention_hours,
            statistics_retention_hours,
            security_event_retention_hours,
        )?;
        let since = now.saturating_sub(u64::from(security_event_retention_hours) * 3600);
        self.prune_security_events(since)?;
        *last_prune_at = now;
        drop(last_prune_at);
        // 维护线程中按需回收磁盘，不再让首页状态或日志分页承担整库 VACUUM。
        if let Err(error) = self.database.vacuum_if_bloated() {
            eprintln!("定时清理后按需压缩数据库失败：{error}");
        }
        Ok(())
    }

    /// 立即清理超出保留窗口的查询日志和统计数据，跳过定时节流。
    /// 用于用户调短保留时间后立刻释放历史数据，无需等待下一轮定时清理。
    pub(crate) fn prune_persisted_data_now(
        &self,
        query_log_retention_hours: u32,
        statistics_retention_hours: u32,
        security_event_retention_hours: u32,
        now: u64,
    ) -> Result<(), String> {
        let mut last_prune_at = self
            .last_prune_at
            .lock()
            .map_err(|_| "读取日志清理时间失败".to_string())?;
        self.database.prune_expired(
            query_log_retention_hours,
            statistics_retention_hours,
            security_event_retention_hours,
        )?;
        let since = now.saturating_sub(u64::from(security_event_retention_hours) * 3600);
        self.prune_security_events(since)?;
        *last_prune_at = now;
        Ok(())
    }

    fn prune_security_events(&self, since: u64) -> Result<(), String> {
        let mut stats = self
            .stats
            .lock()
            .map_err(|_| "读取安全事件失败".to_string())?;
        dns::flush_security_events(&stats)?;
        self.database.prune_security_events(since)?;
        stats
            .security_events
            .retain(|event| event.last_seen_at >= since);
        Ok(())
    }

    fn invalidate_log_stats_cache(&self) {
        if let Ok(mut cache) = self.log_stats_cache.lock() {
            *cache = None;
        }
    }

    pub(crate) fn shutdown(&self) {
        let _ = self.stop_current();
    }
}

pub(crate) fn resolve_statistics_hours(requested: Option<u32>, configured: u32) -> u32 {
    match requested {
        None => configured,
        Some(0) => 0,
        Some(hours) if configured > 0 => hours.min(configured),
        Some(hours) => hours.min(crate::config::MAX_STATISTICS_RETENTION_HOURS),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_update_preserves_latest_settings_and_rejects_stale_subscriptions() {
        let root = FilterUpdateStaging::new(&std::env::temp_dir()).unwrap();
        let staging = FilterUpdateStaging::new(&root.0).unwrap();
        let mut downloaded = AppConfig::default();
        downloaded.filters.truncate(4);
        for filter in &mut downloaded.filters {
            filter.enabled = true;
            filter.rule_count = 123;
            filter.last_updated = Some(42);
            config::write_filter_cache(&staging.0, &filter.id, "||downloaded.example^").unwrap();
        }
        let mut latest = downloaded.clone();
        latest.enabled = false;
        latest.upstream_dns = "9.9.9.9".into();
        latest.blacklist = "||local.example^".into();
        latest.filters[0].name = "用户重命名".into();
        latest.filters[0].rule_count = 1;
        latest.filters[1].url = "https://example.com/new.txt".into();
        latest.filters[1].rule_count = 2;
        latest.filters[2].enabled = false;
        latest.filters[2].rule_count = 3;
        latest.filters.pop();
        let merged = merge_filter_update(&root.0, &staging.0, &latest, &downloaded).unwrap();
        assert!(!merged.config.enabled);
        assert_eq!(merged.config.upstream_dns, "9.9.9.9");
        assert_eq!(merged.config.blacklist, latest.blacklist);
        assert_eq!(merged.config.filters.len(), 3);
        assert_eq!(merged.config.filters[0].name, "用户重命名");
        assert_eq!(merged.config.filters[0].rule_count, 123);
        assert_eq!(merged.config.filters[1], latest.filters[1]);
        assert_eq!(merged.config.filters[2], latest.filters[2]);
        assert_eq!(merged.cache_updates.len(), 1);
        assert!(
            config::read_filter_cache(&root.0, &downloaded.filters[0].id)
                .unwrap()
                .is_none()
        );
        publish_filter_cache_updates(&root.0, &merged.cache_updates).unwrap();
        assert!(
            config::read_filter_cache(&root.0, &downloaded.filters[0].id)
                .unwrap()
                .is_some()
        );
        for filter in &downloaded.filters[1..] {
            assert!(
                config::read_filter_cache(&root.0, &filter.id)
                    .unwrap()
                    .is_none()
            );
        }
        restore_filter_cache_updates(&root.0, &merged.cache_updates).unwrap();
        assert!(
            config::read_filter_cache(&root.0, &downloaded.filters[0].id)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn cancelled_filter_without_download_keeps_existing_cache_and_metadata() {
        let root = FilterUpdateStaging::new(&std::env::temp_dir()).unwrap();
        let staging = FilterUpdateStaging::new(&root.0).unwrap();
        let latest = AppConfig::default();
        let filter = &latest.filters[0];
        config::write_filter_cache(&root.0, &filter.id, "||old.example^").unwrap();
        let merged = merge_filter_update(&root.0, &staging.0, &latest, &latest).unwrap();
        assert_eq!(merged.config.filters, latest.filters);
        assert!(merged.cache_updates.is_empty());
        assert_eq!(
            config::read_filter_cache(&root.0, &filter.id)
                .unwrap()
                .unwrap(),
            "||old.example^"
        );
    }

    #[test]
    fn published_filter_cache_can_restore_previous_content() {
        let root = FilterUpdateStaging::new(&std::env::temp_dir()).unwrap();
        let staging = FilterUpdateStaging::new(&root.0).unwrap();
        let latest = AppConfig::default();
        let mut downloaded = latest.clone();
        let filter = &latest.filters[0];
        downloaded.filters[0].last_updated = Some(42);
        downloaded.filters[0].rule_count = 1;
        config::write_filter_cache(&root.0, &filter.id, "||old.example^").unwrap();
        config::write_filter_cache(&staging.0, &filter.id, "||new.example^").unwrap();

        let merged = merge_filter_update(&root.0, &staging.0, &latest, &downloaded).unwrap();
        publish_filter_cache_updates(&root.0, &merged.cache_updates).unwrap();
        assert_eq!(
            config::read_filter_cache(&root.0, &filter.id)
                .unwrap()
                .unwrap(),
            "||new.example^"
        );

        restore_filter_cache_updates(&root.0, &merged.cache_updates).unwrap();
        assert_eq!(
            config::read_filter_cache(&root.0, &filter.id)
                .unwrap()
                .unwrap(),
            "||old.example^"
        );
    }

    #[test]
    fn automatic_download_does_not_overwrite_concurrent_save_or_stop() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
            sync::mpsc,
        };
        let root = FilterUpdateStaging::new(&std::env::temp_dir()).unwrap();
        let http = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let initial = AppConfig {
            enabled: true,
            listen_host: "127.0.0.1".into(),
            listen_port: port,
            listen_ipv6: false,
            upstream_dns: "127.0.0.1:9".into(),
            fallback_dns: String::new(),
            allow_insecure_http: true,
            filter_proxy_mode: config::FilterProxyMode::Custom,
            filter_proxy_url: format!("http://{}", http.local_addr().unwrap()),
            filters: vec![config::FilterSubscription {
                id: "slow-download".into(),
                name: "slow".into(),
                url: "http://fixture.test/filter.txt".into(),
                ..Default::default()
            }],
            ..AppConfig::default()
        };
        let state = Arc::new(AppState::new(
            initial.clone(),
            Arc::new(Database::open_in_memory().unwrap()),
            root.0.clone(),
            root.0.clone(),
        ));
        save_config_blocking(Arc::clone(&state), initial.clone()).unwrap();
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let http_thread = thread::spawn(move || {
            let (mut stream, _) = http.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
            started_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            let body = "||downloaded.example^";
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let updating = Arc::clone(&state);
        let update_thread =
            thread::spawn(move || update_due_filters_blocking(updating, initial, unix_now()));
        started_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let mut edited = state.current_config().unwrap();
        edited.upstream_dns = "9.9.9.9".into();
        edited.blacklist = "||user.example^".into();
        save_config_blocking(Arc::clone(&state), edited).unwrap();
        stop_dns_blocking(Arc::clone(&state)).unwrap();
        release_tx.send(()).unwrap();
        http_thread.join().unwrap();
        let result = update_thread.join().unwrap().unwrap();
        assert_eq!(result.updated, 1);
        assert!(!result.status.running);
        let latest = state.database.load_config().unwrap().unwrap();
        assert!(!latest.enabled);
        assert_eq!(latest.upstream_dns, "9.9.9.9");
        assert_eq!(latest.blacklist, "||user.example^");
        assert!(latest.filters[0].last_updated.is_some());
    }

    #[test]
    fn unavailable_port_restores_config_and_running_dns() {
        use std::net::{TcpListener, TcpStream};
        let (_data_dir, state) = test_state();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let previous = AppConfig {
            enabled: true,
            listen_host: "127.0.0.1".into(),
            listen_port: port,
            listen_ipv6: false,
            // 使用本地规则确认恢复后的 DNS 实例可应答，避免测试依赖公网 DNS。
            use_filters: true,
            filters: Vec::new(),
            blacklist: "||example.com^".into(),
            ..AppConfig::default()
        };
        save_config_blocking(Arc::clone(&state), previous.clone()).unwrap();
        let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
        let next = AppConfig {
            listen_port: occupied.local_addr().unwrap().port(),
            ..previous.clone()
        };
        let error = save_config_blocking(Arc::clone(&state), next).unwrap_err();
        assert!(error.contains("监听条件预检失败"), "{error}");
        assert!(error.contains("原配置及服务未更改"), "{error}");
        assert_eq!(state.current_config().unwrap().listen_port, port);
        assert_eq!(
            state.database.load_config().unwrap().unwrap().listen_port,
            port
        );
        assert!(!state.server_needs_start().unwrap());
        let response = TcpStream::connect(("127.0.0.1", port));
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client.send_to(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01", ("127.0.0.1", port)).unwrap();
        let mut packet = [0; 512];
        let answer = client.recv(&mut packet);
        state.stop_current().unwrap();
        assert!(response.is_ok());
        assert!(answer.unwrap() >= 12);
        assert_eq!(&packet[..2], &[0x12, 0x34]);
        assert_ne!(packet[2] & 0x80, 0);
        assert_eq!(packet[3] & 0x0f, 0);
    }

    #[test]
    fn unavailable_listen_address_is_rejected_before_stopping_running_dns() {
        let (_data_dir, state) = test_state();
        let previous_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let next_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let previous = AppConfig {
            enabled: true,
            listen_host: "127.0.0.1".into(),
            listen_port: previous_port,
            listen_ipv6: false,
            use_filters: false,
            filters: Vec::new(),
            ..AppConfig::default()
        };
        save_config_blocking(Arc::clone(&state), previous.clone()).unwrap();

        let next = AppConfig {
            listen_host: "192.0.2.1".into(),
            listen_port: next_port,
            ..previous.clone()
        };
        let error = save_config_blocking(Arc::clone(&state), next).unwrap_err();

        assert!(error.contains("监听条件预检失败"), "{error}");
        assert_eq!(state.current_config().unwrap().listen_host, "127.0.0.1");
        assert!(!state.server_needs_start().unwrap());
        state.stop_current().unwrap();
    }

    #[test]
    fn recovery_failure_is_reported_and_retains_previous_config() {
        let (_data_dir, state) = test_state();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let previous = AppConfig {
            listen_host: "127.0.0.1".into(),
            listen_port: occupied.local_addr().unwrap().port(),
            listen_ipv6: false,
            use_filters: false,
            filters: Vec::new(),
            ..AppConfig::default()
        };
        let error = state.restore_config_after_failure(&previous, true, "模拟新配置失败".into());
        assert!(error.contains("恢复也失败"), "{error}");
        assert!(!error.contains("已恢复原配置"));
        assert!(state.server_needs_start().unwrap());
        assert_eq!(
            state.database.load_config().unwrap().unwrap().listen_port,
            previous.listen_port
        );
    }

    #[test]
    fn future_save_and_manual_update_leave_config_untouched() {
        let (_dir, state) = test_state();
        let current = AppConfig {
            enabled: false,
            ..Default::default()
        };
        save_config_blocking(Arc::clone(&state), current.clone()).unwrap();
        let future = AppConfig {
            schema_version: config::CURRENT_CONFIG_SCHEMA_VERSION + 1,
            listen_port: 0,
            ..current.clone()
        };
        assert!(
            save_config_blocking(Arc::clone(&state), future.clone())
                .unwrap_err()
                .contains("高于")
        );
        assert!(
            update_filters_blocking(Arc::clone(&state), future, None)
                .unwrap_err()
                .contains("高于")
        );
        assert_eq!(
            state.database.load_config().unwrap().unwrap().listen_port,
            current.listen_port
        );
        assert_eq!(
            state.current_config().unwrap().schema_version,
            current.schema_version
        );
    }

    #[test]
    fn legacy_manual_filter_update_preserves_server_owned_fields_before_migration() {
        let (_dir, state) = test_state();
        let current = AppConfig {
            enabled: false,
            statistics_enabled: true,
            statistics_retention_hours: 168,
            statistics_ignored_domains: "keep.example".into(),
            listen_ipv6_host: "::1".into(),
            monitoring_api_token: "server-owned-token".into(),
            web_admin_session_idle_minutes: 90,
            dns_cache_optimistic_max_stale_seconds: 1800,
            ..Default::default()
        };
        save_config_blocking(Arc::clone(&state), current).unwrap();
        let legacy = AppConfig {
            enabled: false,
            schema_version: 10,
            query_log_enabled: false,
            query_log_retention_hours: 1,
            ..Default::default()
        };
        update_filters_blocking(Arc::clone(&state), legacy, Some(vec![])).unwrap();
        let saved = state.current_config().unwrap();
        assert!(saved.statistics_enabled);
        assert_eq!(saved.statistics_retention_hours, 168);
        assert_eq!(saved.statistics_ignored_domains, "keep.example");
        assert_eq!(saved.listen_ipv6_host, "::1");
        assert_eq!(saved.monitoring_api_token, "server-owned-token");
        assert_eq!(saved.web_admin_session_idle_minutes, 90);
        assert_eq!(saved.dns_cache_optimistic_max_stale_seconds, 1800);
    }

    #[test]
    fn partial_legacy_rpc_payload_retains_omitted_fields_even_within_a_schema_version() {
        let (_dir, state) = test_state();
        let current = AppConfig {
            enabled: false,
            private_reverse_dns_enabled: false,
            system_hosts_enabled: true,
            security_event_retention_hours: 48,
            ..Default::default()
        };
        save_config_blocking(Arc::clone(&state), current).unwrap();
        let payload: config::ConfigFields =
            serde_json::from_str(r#"{"schema_version":17,"blacklist":"||changed.example^"}"#)
                .unwrap();
        save_config_blocking(Arc::clone(&state), payload).unwrap();
        let saved = state.current_config().unwrap();
        assert!(!saved.enabled);
        assert!(!saved.private_reverse_dns_enabled);
        assert!(saved.system_hosts_enabled);
        assert_eq!(saved.security_event_retention_hours, 48);
        assert_eq!(saved.blacklist, "||changed.example^");
    }

    #[test]
    fn oldest_partial_submission_only_migrates_submitted_fields_and_keeps_http_policy() {
        let (_dir, state) = test_state();
        let current = AppConfig {
            enabled: false,
            listen_host: "127.0.0.1".into(),
            listen_port: 5353,
            rate_limit_per_second: 0,
            refuse_any: false,
            ..Default::default()
        };
        save_config_blocking(Arc::clone(&state), current).unwrap();
        let payload: config::ConfigFields =
            serde_json::from_str(r#"{"blacklist":"||edit.example^"}"#).unwrap();
        save_config_blocking(Arc::clone(&state), payload).unwrap();
        let saved = state.current_config().unwrap();
        assert_eq!(saved.listen_port, 5353);
        assert_eq!(saved.listen_host, "127.0.0.1");
        assert_eq!(saved.rate_limit_per_second, 0);
        assert!(!saved.refuse_any);
        let payload = serde_json::from_str::<config::ConfigFields>(
            r#"{"schema_version":4,"upstream_dns":"http://legacy.example/dns-query","allow_insecure_http":true}"#
        ).unwrap();
        assert!(save_config_blocking(Arc::clone(&state), payload).is_err());
        assert_eq!(
            serde_json::to_value(state.current_config().unwrap()).unwrap(),
            serde_json::to_value(saved).unwrap()
        );
    }

    #[test]
    fn concurrent_rule_patches_keep_all_domains_and_other_settings() {
        let (_dir, state) = test_state();
        let guard = state.lock_config_update().unwrap();
        let ready = Arc::new(std::sync::Barrier::new(9));
        thread::scope(|scope| {
            for i in 0..8 {
                let state = Arc::clone(&state);
                let ready = Arc::clone(&ready);
                scope.spawn(move || {
                    ready.wait();
                    apply_query_log_rule_blocking(
                        state,
                        format!("keep{i}.example"),
                        "block".into(),
                        None,
                    )
                    .unwrap();
                });
            }
            ready.wait();
            save_config_locked(
                &state,
                AppConfig {
                    enabled: false,
                    listen_port: 5353,
                    listen_host: "127.0.0.1".into(),
                    ..Default::default()
                },
                &guard,
            )
            .unwrap();
            drop(guard);
        });
        let saved = state.database.load_config().unwrap().unwrap();
        assert_eq!(saved.listen_port, 5353);
        for i in 0..8 {
            assert!(saved.blacklist.contains(&format!("||keep{i}.example^")));
        }
    }

    #[cfg(windows)]
    #[test]
    fn managed_dns_guard_covers_save_stop_and_manual_filter_submission() {
        let (dir, state) = test_state();
        let original = AppConfig {
            enabled: false,
            ..Default::default()
        };
        save_config_blocking(Arc::clone(&state), original.clone()).unwrap();
        // 状态无法确认时也按已接管保护，测试不接触真实网卡。
        std::fs::write(dir.path().join("system-dns-backup.json"), b"incomplete").unwrap();
        let next = AppConfig {
            enabled: true,
            listen_ipv6: true,
            listen_ipv6_host: "2001:db8::5".into(),
            ..original
        };
        assert!(
            save_config_blocking(Arc::clone(&state), next.clone())
                .unwrap_err()
                .contains("IPv6")
        );
        assert!(
            update_filters_blocking(Arc::clone(&state), next, None)
                .unwrap_err()
                .contains("IPv6")
        );
        assert!(
            stop_dns_blocking(Arc::clone(&state))
                .unwrap_err()
                .contains("接管")
        );
        assert_eq!(
            state
                .database
                .load_config()
                .unwrap()
                .unwrap()
                .listen_ipv6_host,
            "::"
        );
    }

    #[test]
    fn legacy_save_preserves_configured_ipv6_listen_address() {
        let (_data_dir, state) = test_state();
        let current = AppConfig {
            enabled: false,
            listen_ipv6_host: "::1".into(),
            ..AppConfig::default()
        };
        save_config_blocking(Arc::clone(&state), current.clone()).unwrap();
        let legacy_submission = AppConfig {
            schema_version: 17,
            listen_ipv6_host: "::".into(),
            upstream_dns: "9.9.9.9".into(),
            ..current
        };

        save_config_blocking(Arc::clone(&state), legacy_submission).unwrap();

        let saved = state.current_config().unwrap();
        assert_eq!(saved.listen_ipv6_host, "::1");
        assert_eq!(saved.upstream_dns, "9.9.9.9");
    }

    #[test]
    fn legacy_save_preserves_web_auth_settings() {
        let (_data_dir, state) = test_state();
        let current = AppConfig {
            enabled: false,
            web_admin_session_idle_minutes: 240,
            web_admin_secure_cookie: true,
            ..AppConfig::default()
        };
        save_config_blocking(Arc::clone(&state), current.clone()).unwrap();
        let legacy_submission = AppConfig {
            schema_version: 18,
            upstream_dns: "9.9.9.9".into(),
            web_admin_session_idle_minutes: 60,
            web_admin_secure_cookie: false,
            ..current
        };

        save_config_blocking(Arc::clone(&state), legacy_submission).unwrap();

        let saved = state.current_config().unwrap();
        assert_eq!(saved.web_admin_session_idle_minutes, 240);
        assert!(saved.web_admin_secure_cookie);
        assert_eq!(saved.upstream_dns, "9.9.9.9");
    }

    #[test]
    fn failed_start_restores_disabled_config() {
        let (_data_dir, state) = test_state();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let previous = AppConfig {
            enabled: false,
            listen_host: "127.0.0.1".into(),
            listen_port: occupied.local_addr().unwrap().port(),
            listen_ipv6: false,
            use_filters: false,
            filters: Vec::new(),
            ..AppConfig::default()
        };
        save_config_blocking(Arc::clone(&state), previous.clone()).unwrap();

        let error = start_dns_blocking(Arc::clone(&state)).unwrap_err();

        assert!(error.contains("已恢复原配置及服务状态"), "{error}");
        assert!(!state.current_config().unwrap().enabled);
        assert!(!state.database.load_config().unwrap().unwrap().enabled);
        assert!(state.server_needs_start().unwrap());
    }

    fn test_state() -> (tempfile::TempDir, Arc<AppState>) {
        let database = Arc::new(Database::open_in_memory().expect("内存数据库应可打开"));
        let data_dir = tempfile::tempdir().expect("测试数据目录应可创建");
        let state = Arc::new(AppState::new(
            AppConfig::default(),
            database,
            data_dir.path().to_path_buf(),
            data_dir.path().to_path_buf(),
        ));
        (data_dir, state)
    }

    #[test]
    fn system_dns_rollback_restores_original_port_enabled_flag_and_actual_runtime() {
        use std::net::{TcpListener, TcpStream};
        for (enabled, was_running) in [(true, true), (true, false), (false, false), (false, true)] {
            let (_dir, state) = test_state();
            let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let original_port = listener.local_addr().unwrap().port();
            let takeover_listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
            let takeover_port = takeover_listener.local_addr().unwrap().port();
            let config = AppConfig {
                enabled,
                listen_port: original_port,
                listen_host: "127.0.0.1".into(),
                listen_ipv6: false,
                monitoring_api_enabled: false,
                use_filters: false,
                ..AppConfig::default()
            };
            state.replace_config(config.clone()).unwrap();
            state.commit_config(config.clone()).unwrap();
            drop(listener);
            if was_running {
                state.start_current().unwrap();
            }
            let snapshot = SystemDnsRuntime::capture(&state, &config).unwrap();
            drop(takeover_listener);
            let applied = SystemDnsRuntime {
                enabled: true,
                listen_port: takeover_port,
                was_running: true,
            }
            .apply_uncommitted(&state)
            .unwrap();
            // 接管验证完成并显式提交前，并发 get_config 看到的 committed_config 仍保持原基线。
            let committed_during_verify = state.committed_config().unwrap();
            assert_eq!(
                (
                    committed_during_verify.enabled,
                    committed_during_verify.listen_port
                ),
                (enabled, original_port)
            );
            assert_eq!(
                (applied.enabled, applied.listen_port),
                (true, takeover_port)
            );

            let error = snapshot
                .rollback(&state, || {
                    assert!(state.server_needs_start().unwrap());
                    Err("解析验证失败".into())
                })
                .unwrap_err();
            assert_eq!(error, "解析验证失败");
            for restored in [
                state.current_config().unwrap(),
                state.committed_config().unwrap(),
                state.database.load_config().unwrap().unwrap(),
            ] {
                assert_eq!(
                    (restored.enabled, restored.listen_port),
                    (enabled, original_port)
                );
            }
            assert_eq!(!state.server_needs_start().unwrap(), was_running);
            if was_running {
                TcpStream::connect(("127.0.0.1", original_port)).unwrap();
            }
            state.stop_current().unwrap();
        }
    }

    #[test]
    fn toggling_system_hosts_only_hot_swaps_filter_runtime() {
        let previous = AppConfig::default();
        let next = AppConfig {
            system_hosts_enabled: true,
            ..previous.clone()
        };
        assert!(filter_runtime_changed(&previous, &next));
        assert!(filter_runtime_changed(&next, &previous));
        assert!(!needs_dns_restart(&previous, &next));
    }

    #[test]
    fn enabling_anonymization_while_stopped_rekeys_existing_client_rankings() {
        let (_dir, state) = test_state();
        let mut config = AppConfig {
            enabled: false,
            statistics_enabled: false,
            ..Default::default()
        };
        save_config_blocking(Arc::clone(&state), config.clone()).unwrap();
        for address in ["192.0.2.7", "192.0.2.22"] {
            let ip = address.parse().unwrap();
            dns::stats::record_blocked_query(&state.stats, "old.example", ip, "list", true);
            state.stats.lock().unwrap().add_packet_bytes(
                dns::TrafficTotals {
                    client_bytes_out: 12,
                    ..Default::default()
                },
                Some(("old.example", ip)),
            );
        }
        config.anonymize_client_ip = true;
        let status = save_config_blocking(Arc::clone(&state), config).unwrap();
        assert!(!status.running);
        assert_eq!(status.stats.blocked, 2);
        assert_eq!(status.stats.traffic_totals.client_bytes_out, 24);
        for (ranks, expected) in [
            (&status.stats.client_requests, 2),
            (&status.stats.client_blocked, 2),
            (&status.stats.client_traffic, 24),
        ] {
            assert_eq!(ranks.len(), 1);
            assert_eq!(ranks["192.0.2.0"], expected);
        }
    }

    #[test]
    fn clearing_runtime_statistics_preserves_operational_counters() {
        let (_dir, state) = test_state();
        save_config_blocking(
            Arc::clone(&state),
            AppConfig {
                enabled: false,
                statistics_enabled: false,
                ..Default::default()
            },
        )
        .unwrap();
        dns::stats::record_query(
            &state.stats,
            "old.example",
            "192.0.2.7".parse().unwrap(),
            true,
        );
        state.stats.lock().unwrap().rate_limited_total = 7;
        clear_query_logs_blocking(&state).unwrap();
        assert_eq!(state.stats.lock().unwrap().queries, 1);
        let status = clear_statistics_blocking(&state).unwrap();
        assert!(status.stats.query_domains.is_empty());
        assert_eq!(status.stats.queries, 0);
        assert_eq!(status.stats.rate_limited_total, 7);
    }

    #[test]
    fn clearing_security_events_orders_pending_writes_before_delete() {
        let (_data_dir, state) = test_state();
        let writer = crate::dns::security_events::SecurityEventWriter::start(
            Arc::clone(&state.stats),
            Arc::clone(&state.database),
        );
        for index in 0..300 {
            crate::dns::stats::record_access_denied(
                &state.stats,
                "192.0.2.1".parse().unwrap(),
                crate::dns::DnsTransport::Udp,
                format!("old-{index}"),
            );
        }
        clear_security_events_blocking(&state).unwrap();
        crate::dns::stats::record_access_denied(
            &state.stats,
            "192.0.2.1".parse().unwrap(),
            crate::dns::DnsTransport::Udp,
            "new".into(),
        );
        writer.stop();
        let events = state.database.recent_security_events(1000).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].reason, "new");
        assert_eq!(state.stats.lock().unwrap().security_events.len(), 1);
    }

    #[test]
    fn new_state_restores_persisted_security_events_without_starting_dns() {
        let database = Arc::new(Database::open_in_memory().expect("内存数据库应可打开"));
        let now = crate::dns::stats::current_second();
        let persisted = crate::dns::SecurityEvent {
            event_type: crate::dns::SecurityEventType::WebAuthFailed,
            protocol: crate::dns::DnsTransport::Tcp,
            client_ip: "192.0.2.9".into(),
            reason: "密码错误".into(),
            first_seen_at: now,
            last_seen_at: now,
            count: 3,
        };
        database
            .append_security_events(std::slice::from_ref(&persisted))
            .unwrap();

        let data_dir = tempfile::tempdir().expect("测试数据目录应可创建");
        let state = AppState::new(
            AppConfig::default(),
            database,
            data_dir.path().to_path_buf(),
            data_dir.path().to_path_buf(),
        );

        // DNS 一次都没启动，界面读的内存队列里也应该有这条登录失败记录
        let events = state.stats.lock().unwrap().security_events.clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].reason, "密码错误");
        assert_eq!(events[0].count, 3);
        assert_eq!(state.status(false).stats.security_events.len(), 1);
    }

    #[cfg(any(
        all(feature = "web-admin", target_os = "linux"),
        all(test, feature = "web-admin")
    ))]
    #[test]
    fn repeated_web_admin_events_persist_one_increment_each() {
        let (_data_dir, state) = test_state();
        for _ in 0..3 {
            state.record_web_admin_security_event(
                crate::dns::SecurityEventType::WebAuthFailed,
                "192.0.2.9".into(),
                "Web 管理登录密码错误".into(),
            );
        }

        // 内存队列聚合成一条，计数 3
        let events = state.stats.lock().unwrap().security_events.clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].count, 3);
        // 落盘是 `count = count + excluded.count`，所以每次只能报 1；写累计值会得到 1+2+3=6
        let persisted = state.database.recent_security_events(100).unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].count, 3);
    }

    #[test]
    fn pruning_security_events_removes_pending_and_in_memory_history() {
        let (_data_dir, state) = test_state();
        let writer = crate::dns::security_events::SecurityEventWriter::start(
            Arc::clone(&state.stats),
            Arc::clone(&state.database),
        );
        let old = crate::dns::SecurityEvent {
            event_type: crate::dns::SecurityEventType::AccessDenied,
            protocol: crate::dns::DnsTransport::Udp,
            client_ip: "192.0.2.1".into(),
            reason: "old".into(),
            first_seen_at: 1,
            last_seen_at: 2,
            count: 1,
        };
        {
            let mut stats = state.stats.lock().unwrap();
            stats.security_events.push_back(old.clone());
            stats
                .security_event_sender
                .as_ref()
                .unwrap()
                .send(crate::dns::security_events::SecurityEventMessage::Event(
                    old,
                ))
                .unwrap();
        }
        let now = unix_now();
        state.prune_persisted_data_now(24, 24, 24, now).unwrap();
        assert!(state.stats.lock().unwrap().security_events.is_empty());
        writer.stop();
        assert!(
            state
                .database
                .recent_security_events(1000)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn interactive_reads_do_not_run_database_maintenance() {
        let (_data_dir, state) = test_state();

        let _ = state.status_with_log_stats(false, true);
        query_logs_blocking(
            Arc::clone(&state),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(1),
            Some(50),
        )
        .expect("查询日志应可读取");

        assert_eq!(
            *state.last_prune_at.lock().expect("清理状态应可读取"),
            0,
            "首页和日志分页都不应触发保留期清理"
        );
    }

    #[test]
    fn maintenance_path_updates_its_own_throttle() {
        let (_data_dir, state) = test_state();
        let now = unix_now();
        let config = state.current_config().expect("配置应可读取");

        state
            .maintain_persisted_data_if_due(
                config.query_log_retention_hours,
                config.statistics_retention_hours,
                config.security_event_retention_hours,
                now,
            )
            .expect("后台维护应成功");

        assert_eq!(*state.last_prune_at.lock().expect("清理状态应可读取"), now);
    }

    #[test]
    fn status_reports_explicit_stats_source_for_persisted_and_runtime_modes() {
        let (_data_dir, state) = test_state();

        let persisted = state.status_with_log_stats_window(false, true, Some(24));
        assert_eq!(persisted.stats_source.as_deref(), Some("persisted"));
        assert_eq!(persisted.log_stats_window_hours, Some(24));

        let mut cfg = state.current_config().expect("配置应可读取");
        cfg.statistics_enabled = false;
        state.replace_config(cfg.clone()).expect("写入配置应成功");
        state.commit_config(cfg).expect("提交配置应成功");

        let runtime = state.status_with_log_stats_window(false, true, Some(24));
        assert_eq!(runtime.stats_source.as_deref(), Some("runtime"));
        assert_eq!(runtime.log_stats_window_hours, None);
        assert_eq!(runtime.log_stats_error, None);
    }

    #[test]
    fn status_persists_window_cache_counts_independently_of_runtime_cache() {
        let (_data_dir, state) = test_state();
        let make_entry =
            |domain: &str, source: &str, outcome: crate::database::CacheLookupOutcome| {
                crate::database::QueryLogEntry {
                    domain: domain.into(),
                    query_type: 1,
                    query_class: 1,
                    transport: "udp".into(),
                    response_source: source.into(),
                    response: None,
                    client_ip: Some("192.168.1.9".into()),
                    blocked: false,
                    forwarded: source == "upstream",
                    failed: false,
                    upstream_server: (source == "upstream").then(|| "1.1.1.1:53".into()),
                    upstream_duration_ms: (source == "upstream").then_some(15),
                    processing_duration_ms: 2.0,
                    error: None,
                    matched_rule: None,
                    rule_source: None,
                    rule_type: None,
                    important_overrode: false,
                    allowlist_rule: None,
                    traffic: crate::dns::TrafficTotals::default(),
                    cache_outcome: outcome,
                }
            };

        state
            .database
            .insert_query_logs(&[
                (
                    make_entry(
                        "hit1.example",
                        "cache",
                        crate::database::CacheLookupOutcome::Hit,
                    ),
                    false,
                ),
                (
                    make_entry(
                        "hit2.example",
                        "cache",
                        crate::database::CacheLookupOutcome::Hit,
                    ),
                    false,
                ),
                (
                    make_entry(
                        "miss.example",
                        "upstream",
                        crate::database::CacheLookupOutcome::Miss,
                    ),
                    false,
                ),
            ])
            .expect("测试查询日志应写入成功");
        state.invalidate_log_stats_cache();

        // 即使当前服务未启动或内存缓存刚清空（runtime_cache_* = 0），持久化窗口仍返回历史命中与未命中。
        for hours in [Some(24), Some(0)] {
            let status = state.status_with_log_stats_window(true, true, hours);
            assert_eq!(status.stats_source.as_deref(), Some("persisted"));
            assert_eq!(status.stats.cache_hits, 2);
            assert_eq!(status.stats.cache_misses, 1);
            assert_eq!(status.stats.runtime_cache_hits, 0);
            assert_eq!(status.stats.runtime_cache_misses, 0);
        }
    }

    #[test]
    fn cancellation_is_atomic_across_queue_and_running_publication() {
        use std::sync::Barrier;
        let (_dir, state) = test_state();
        // 精确覆盖发布前、与发布争锁、发布后三种时序，不依赖 sleep 或调度速度。
        for order in 0..3 {
            let id = format!("task-{order}");
            let queued = Barrier::new(2);
            let published = Barrier::new(2);
            let cancelled = Barrier::new(2);
            thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    state.queue_filter_update(Some(&id), None).unwrap();
                    queued.wait();
                    if order == 0 {
                        cancelled.wait();
                    }
                    let was_cancelled = state.begin_filter_update(Some(&id)).unwrap();
                    if order == 2 {
                        published.wait();
                    }
                    if order != 0 {
                        cancelled.wait();
                    }
                    was_cancelled
                });
                queued.wait();
                if order == 2 {
                    published.wait();
                }
                state.request_filter_update_cancel(Some(&id)).unwrap();
                cancelled.wait();
                let was_cancelled = worker.join().unwrap();
                if order != 1 {
                    assert_eq!(was_cancelled, order == 0);
                }
                let snapshot = state.filter_update_progress().unwrap();
                assert!(snapshot.running && snapshot.cancel_requested);
                assert!(snapshot.recent_tasks.back().unwrap().cancel_requested);
                assert!(state.filter_update_cancel.load(Ordering::Acquire));
                state.finish_filter_update(true);
            });
        }
    }

    #[test]
    fn queued_task_is_visible_and_cannot_overwrite_newer_config() {
        use std::sync::Barrier;
        let (_dir, state) = test_state();
        let config = AppConfig {
            enabled: false,
            listen_port: 5353,
            ..Default::default()
        };
        let ticket = state.prepare_filter_update("queued".into()).unwrap();
        let lock = state.filter_update_lock.lock().unwrap();
        let start = Barrier::new(2);
        thread::scope(|scope| {
            let worker = scope.spawn(|| {
                start.wait();
                update_filters_blocking_with_ticket(
                    Arc::clone(&state),
                    config.clone(),
                    Some(vec![]),
                    Some("queued".into()),
                    Some(ticket.clone()),
                )
            });
            start.wait();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let progress = state.filter_update_progress().unwrap();
                if let Some(task) = progress.recent_tasks.front() {
                    assert!(!progress.running);
                    assert_eq!(task.phase, FilterTaskPhase::Queued);
                    assert_eq!(task.task_id, "queued");
                    break;
                }
                if Instant::now() > deadline {
                    drop(lock);
                    panic!("等待更新锁之前必须登记任务");
                }
                thread::yield_now();
            }
            let snapshot = state.close_filter_update_ticket("queued", &ticket).unwrap();
            assert!(snapshot.closed_task_id.is_none());
            assert!(!snapshot.recent_tasks[0].cancel_requested);
            let newer = AppConfig {
                listen_port: 5454,
                ..config.clone()
            };
            save_config_blocking(Arc::clone(&state), newer).unwrap();
            drop(lock);
            assert!(worker.join().unwrap().unwrap_err().contains("配置已更改"));
        });
        assert_eq!(state.committed_config().unwrap().listen_port, 5454);
        let result = update_filters_blocking_with_task(
            Arc::clone(&state),
            state.committed_config().unwrap(),
            Some(vec![]),
            Some("next".into()),
        )
        .unwrap();
        assert!(result.config_committed);
        assert_eq!(result.task_id.as_deref(), Some("next"));
        let snapshot = state.filter_update_progress().unwrap();
        assert_eq!(snapshot.last_finished_task_id.as_deref(), Some("next"));
        assert_eq!(snapshot.recent_tasks[0].phase, FilterTaskPhase::Finished);
        assert!(!snapshot.recent_tasks[0].succeeded);
        assert!(!snapshot.recent_tasks[0].config_committed);
        assert!(snapshot.recent_tasks[1].config_committed);
        assert!(snapshot.recent_tasks[1].succeeded);
    }

    #[test]
    fn filter_task_history_is_bounded_and_never_evicts_live_tasks() {
        let (_dir, state) = test_state();
        state.queue_filter_update(Some("waiting"), None).unwrap();
        state.request_filter_update_cancel(Some("waiting")).unwrap();
        for n in 0..150 {
            let id = format!("completed-{n}");
            state.queue_filter_update(Some(&id), None).unwrap();
            assert!(!state.begin_filter_update(Some(&id)).unwrap());
            state.finish_filter_update(true);
        }
        let progress = state.filter_update_progress().unwrap();
        assert_eq!(progress.recent_tasks.len(), 64);
        assert_eq!(progress.recent_tasks.front().unwrap().task_id, "waiting");
        assert!(state.begin_filter_update(Some("waiting")).unwrap());
        state.finish_filter_update(true);
    }

    #[test]
    fn filter_update_cancel_by_task_id_is_scoped_and_aborts_queued_task_before_commit() {
        let (_data_dir, state) = test_state();
        let original = state.current_config().expect("配置应可读取");

        // 模拟 task-a 正在运行，此时收到 task-b 的取消请求：绝不能误取消 task-a。
        state.queue_filter_update(Some("task-a"), None).unwrap();
        assert!(!state.begin_filter_update(Some("task-a")).unwrap());
        let progress = state
            .request_filter_update_cancel(Some("task-b"))
            .expect("取消请求应成功");
        assert!(!progress.cancel_requested);
        assert!(!state.filter_update_cancel.load(Ordering::Acquire));

        // 结束 task-a，随后 task-b 执行更新（尝试修改 listen_port=5432）：
        // 因 task-b 已在排队期间被取消，进入互斥区后直接返回且绝不提交配置。
        state.finish_filter_update(true);
        let mut modified = original.clone();
        modified.listen_port = 5432;
        let result = update_filters_blocking_with_task(
            Arc::clone(&state),
            modified,
            Some(vec![]),
            Some("task-b".to_string()),
        )
        .expect("预取消任务应干净返回");
        assert_eq!(result.task_id.as_deref(), Some("task-b"));
        assert!(!result.config_committed);
        assert!(result.message.contains("取消"));
        assert_eq!(
            state.current_config().expect("配置应可读取").listen_port,
            original.listen_port
        );
        let after = state.filter_update_progress().expect("进度应可读");
        assert_eq!(after.last_finished_task_id.as_deref(), Some("task-b"));
        assert!(!after.last_finished_config_committed);

        // 再次对已结束的 task-b 发取消，不得影响后续新启动的 task-c。
        state.queue_filter_update(Some("task-c"), None).unwrap();
        assert!(!state.begin_filter_update(Some("task-c")).unwrap());
        let _ = state
            .request_filter_update_cancel(Some("task-b"))
            .expect("旧任务取消应被忽略");
        assert!(!state.filter_update_cancel.load(Ordering::Acquire));
        state.finish_filter_update(true);
    }
}
