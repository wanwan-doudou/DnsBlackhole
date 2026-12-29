use super::*;

pub(crate) fn start_dns_blocking(state: Arc<AppState>) -> Result<RuntimeStatus, String> {
    #[cfg(windows)]
    let guard = state.lock_config_update()?;
    #[cfg(not(windows))]
    let _runtime_guard = state
        .runtime_update_lock
        .lock()
        .map_err(|_| "DNS 运行状态更新任务异常".to_string())?;
    let previous = state.current_config()?;
    let was_running = !state.server_needs_start()?;
    let mut config = previous.clone();
    config.enabled = true;
    config.validate()?;
    #[cfg(windows)]
    guard.validate(&state, &config)?;
    state.database.save_config(&config)?;
    if let Err(error) = state.replace_config(config.clone()) {
        return Err(state.restore_config_after_failure(&previous, was_running, error));
    }
    if let Err(error) = state.start_current() {
        return Err(state.restore_config_after_failure(&previous, was_running, error));
    }
    state.commit_config(config)?;
    state.invalidate_log_stats_cache();
    Ok(state.status(true))
}

pub(crate) fn stop_dns_blocking(state: Arc<AppState>) -> Result<RuntimeStatus, String> {
    let guard = state.lock_config_update()?;
    let mut config = state.current_config()?;
    config.enabled = false;
    guard.validate(&state, &config)?;
    stop_dns_locked(&state, config)
}

fn stop_dns_locked(state: &AppState, config: AppConfig) -> Result<RuntimeStatus, String> {
    state.database.save_config(&config)?;
    state.replace_config(config.clone())?;
    state.stop_current()?;
    state.commit_config(config)?;
    state.set_error(None);
    state.invalidate_log_stats_cache();
    Ok(state.status(true))
}

/// Linux 接管只更改这两项配置。自启动意图与事务前的实际运行态分别保存。
#[cfg(any(all(feature = "system-service", target_os = "linux"), test))]
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct SystemDnsRuntime {
    pub(crate) enabled: bool,
    pub(crate) listen_port: u16,
    pub(crate) was_running: bool,
}

#[cfg(any(all(feature = "system-service", target_os = "linux"), test))]
impl SystemDnsRuntime {
    pub(crate) fn capture(state: &AppState, config: &AppConfig) -> Result<Self, String> {
        Ok(Self {
            enabled: config.enabled,
            listen_port: config.listen_port,
            was_running: !state.server_needs_start()?,
        })
    }

    fn config(self, state: &AppState) -> Result<AppConfig, String> {
        Ok(AppConfig {
            enabled: self.enabled,
            listen_port: self.listen_port,
            ..state.current_config()?
        })
    }

    /// 调用方在切换系统文件前已取得运行锁，直至验证或回滚结束才释放。
    /// 仅切换运行时与工作配置，不提前发布 `committed_config`，由外层事务全部验证落盘后再提交。
    pub(crate) fn apply_uncommitted(self, state: &AppState) -> Result<AppConfig, String> {
        let config = self.config(state)?;
        state.database.save_config(&config)?;
        state.replace_config(config.clone())?;
        if self.was_running {
            state.start_current()?;
        } else {
            state.stop_current()?;
        }
        state.set_error(None);
        state.invalidate_log_stats_cache();
        Ok(config)
    }

    pub(crate) fn rollback(
        self,
        state: &AppState,
        restore_resolver: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), String> {
        let mut errors: Vec<_> = state.stop_current().err().into_iter().collect();
        errors.extend(restore_resolver().err());
        // 即使 resolved 验证失败，独立监听原端口的 DNS 仍应恢复。
        match self.config(state) {
            Ok(config) => {
                errors.extend(state.restore_config_and_runtime(&config, self.was_running))
            }
            Err(error) => errors.push(error),
        }
        state.invalidate_log_stats_cache();
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("；"))
        }
    }
}

pub(crate) fn pause_protection_blocking(
    state: &AppState,
    duration_seconds: u64,
) -> Result<RuntimeStatus, String> {
    if !(60..=24 * 3600).contains(&duration_seconds) {
        return Err("暂停时长必须在 1 分钟到 24 小时之间".to_string());
    }
    if !state.status(false).running {
        return Err("DNS 服务未运行，无法暂停过滤保护".to_string());
    }
    state.protection_paused_until.store(
        unix_now().saturating_add(duration_seconds),
        Ordering::Release,
    );
    Ok(state.status(false))
}

pub(crate) fn resume_protection_blocking(state: &AppState) -> Result<RuntimeStatus, String> {
    state.protection_paused_until.store(0, Ordering::Release);
    Ok(state.status(false))
}

pub(super) fn active_pause_deadline(deadline: &AtomicU64, now: u64) -> Option<u64> {
    let deadline = deadline.load(Ordering::Acquire);
    (deadline > now).then_some(deadline)
}

pub(crate) fn clear_dns_cache_blocking(state: &AppState) -> Result<RuntimeStatus, String> {
    let server = state
        .server
        .lock()
        .map_err(|_| "读取 DNS 服务状态失败".to_string())?;
    if let Some(server) = server.as_ref() {
        server.clear_cache()?;
    }
    drop(server);
    Ok(state.status(true))
}

pub(crate) fn spawn_runtime_watchdog(state: Arc<AppState>) {
    thread::spawn(move || {
        loop {
            let interval = state
                .current_config()
                .map(|config| config.runtime_watchdog_interval_seconds.clamp(10, 3600))
                .unwrap_or_else(|_| AppConfig::default().runtime_watchdog_interval_seconds);
            thread::sleep(Duration::from_secs(interval));

            let _runtime_guard = match state.runtime_update_lock.lock() {
                Ok(guard) => guard,
                Err(_) => {
                    state.set_error(Some("DNS 自恢复任务状态异常".to_string()));
                    continue;
                }
            };
            let config = state.current_config().unwrap_or_default();
            if !config.enabled || !config.runtime_watchdog_enabled {
                continue;
            }

            let should_restart = match state.server.lock() {
                Ok(server) => match server.as_ref() {
                    Some(server) => server.has_finished_threads(),
                    None => true,
                },
                Err(_) => {
                    state.set_error(Some("DNS 自恢复无法读取服务状态".to_string()));
                    false
                }
            };

            if should_restart && let Err(error) = state.start_current() {
                state.set_error(Some(format!("DNS 自恢复重启失败：{error}")));
            }
        }
    });
}

/// 数据保留期清理和整库压缩可能耗时数秒，必须与首页状态、日志分页等交互请求解耦。
/// 维护线程每分钟检查一次，实际清理由小时级节流控制；查询 SQL 自身仍按保留窗口过滤，
/// 因此启动后的短暂延迟不会让过期数据重新出现在界面上。
pub(crate) fn spawn_database_maintenance(state: Arc<AppState>) {
    thread::spawn(move || {
        loop {
            thread::sleep(DATABASE_MAINTENANCE_CHECK_INTERVAL);
            let Ok(_runtime_guard) = state.runtime_update_lock.lock() else {
                continue;
            };
            let Ok(config) = state.current_config() else {
                continue;
            };
            if let Err(error) = state.maintain_persisted_data_if_due(
                config.query_log_retention_hours,
                config.statistics_retention_hours,
                config.security_event_retention_hours,
                unix_now(),
            ) {
                eprintln!("数据库后台维护失败：{error}");
            }
        }
    });
}

pub(super) fn spawn_database_maintenance_now(state: Arc<AppState>) {
    thread::spawn(move || {
        // 与配置保存串行后再读取当前值，避免连续保存时用旧窗口误删数据。
        let Ok(_runtime_guard) = state.runtime_update_lock.lock() else {
            return;
        };
        let Ok(config) = state.current_config() else {
            return;
        };
        if let Err(error) = state.prune_persisted_data_now(
            config.query_log_retention_hours,
            config.statistics_retention_hours,
            config.security_event_retention_hours,
            unix_now(),
        ) {
            eprintln!("缩短保留期后的后台清理失败：{error}");
            return;
        }
        if let Err(error) = state.database.vacuum() {
            eprintln!("缩短保留期后的后台压缩失败：{error}");
        }
        state.invalidate_log_stats_cache();
    });
}

#[cfg(not(windows))]
pub(crate) fn spawn_initial_runtime(state: Arc<AppState>) {
    thread::spawn(move || {
        initialize_runtime_blocking(&state);
    });
}

pub(crate) fn initialize_runtime_blocking(state: &AppState) -> Option<RuleLoadSource> {
    let total_started = Instant::now();
    let lock_started = Instant::now();
    let _runtime_guard = match state.runtime_update_lock.lock() {
        Ok(guard) => guard,
        Err(_) => {
            state.set_error(Some("DNS 初始化任务状态异常".to_string()));
            return None;
        }
    };
    crate::performance::log_service("服务启动", "DNS 初始化锁等待", lock_started);
    let config = match state.current_config() {
        Ok(config) => config,
        Err(error) => {
            state.set_error(Some(error));
            return None;
        }
    };
    if !config.enabled {
        return None;
    }

    let result = match state.start_current() {
        Ok(source) => Some(source),
        Err(error) => {
            eprintln!("DNS 服务启动失败：{error}");
            state.set_error(Some(error));
            None
        }
    };
    crate::performance::log_service("服务启动", "DNS 运行时初始化总计", total_started);
    result
}
