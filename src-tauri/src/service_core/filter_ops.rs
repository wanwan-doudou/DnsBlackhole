use super::*;

struct FilterUpdateProgressGuard<'a>(&'a AppState);

impl Drop for FilterUpdateProgressGuard<'_> {
    fn drop(&mut self) {
        self.0.finish_filter_update();
    }
}

/// 更新启用的远程清单并应用。前端事件通知由调用方处理。
pub(crate) fn update_filters_blocking(
    state: Arc<AppState>,
    config: impl config::SubmittedConfig,
    filter_ids: Option<Vec<String>>,
) -> Result<FilterUpdateResult, String> {
    let scope = match filter_ids {
        Some(ids) => FilterUpdateScope::ManualOnly(ids),
        None => FilterUpdateScope::ManualAll,
    };
    update_filters_blocking_with_scope(state, config, scope)
}

pub(super) fn update_due_filters_blocking(
    state: Arc<AppState>,
    config: AppConfig,
    now: u64,
) -> Result<FilterUpdateResult, String> {
    update_filters_blocking_with_scope(state, config, FilterUpdateScope::AutomaticDueAt(now))
}

fn update_filters_blocking_with_scope(
    state: Arc<AppState>,
    submission: impl config::SubmittedConfig,
    scope: FilterUpdateScope,
) -> Result<FilterUpdateResult, String> {
    let _update_guard = state
        .filter_update_lock
        .lock()
        .map_err(|_| "清单更新任务状态异常".to_string())?;
    // 手动更新沿用“提交当前编辑后更新”的语义，但提交必须发生在下载前。
    // 自动更新只从服务端取快照，绝不提交调用方的旧配置。
    if !matches!(scope, FilterUpdateScope::AutomaticDueAt(_)) {
        save_config_blocking(Arc::clone(&state), submission)?;
    }
    let mut config = state.current_config()?;
    state.begin_filter_update();
    let _progress_guard = FilterUpdateProgressGuard(&state);
    let staging = FilterUpdateStaging::new(&state.data_dir)?;
    let report = match &scope {
        FilterUpdateScope::ManualAll => filters::update_enabled_filters(
            &staging.0,
            &mut config,
            &state.filter_update_cancel,
            |progress| state.record_filter_update_progress(progress),
        )?,
        FilterUpdateScope::ManualOnly(ids) => filters::update_selected_filters(
            &staging.0,
            &mut config,
            ids,
            &state.filter_update_cancel,
            |progress| state.record_filter_update_progress(progress),
        )?,
        FilterUpdateScope::AutomaticDueAt(now) => filters::update_due_filters(
            &staging.0,
            &mut config,
            *now,
            &state.filter_update_cancel,
            |progress| state.record_filter_update_progress(progress),
        )?,
    };
    let _runtime_guard = state
        .runtime_update_lock
        .lock()
        .map_err(|_| "DNS 运行状态更新任务异常".to_string())?;
    let previous = state.current_config()?;
    let merged = merge_filter_update(&state.data_dir, &staging.0, &previous, &config)?;
    config = merged.config;
    let was_running = !state.server_needs_start()?;
    state.database.save_config(&config)?;
    if let Err(error) = publish_filter_cache_updates(&state.data_dir, &merged.cache_updates) {
        let mut failures = error.rollback_failures;
        if let Err(error) = state.database.save_config(&previous) {
            failures.push(error);
        }
        let message = if failures.is_empty() {
            format!("清单更新应用失败：{}；已恢复原配置和清单缓存", error.cause)
        } else {
            format!(
                "清单更新应用失败：{}；恢复也失败：{}",
                error.cause,
                failures.join("；")
            )
        };
        state.set_error(Some(message.clone()));
        return Err(message);
    }
    if let Err(error) = state.replace_config(config.clone()) {
        let failures = restore_filter_cache_updates(&state.data_dir, &merged.cache_updates)
            .err()
            .into_iter()
            .collect();
        return Err(state.restore_config_after_failure_with(
            &previous,
            was_running,
            error,
            failures,
        ));
    }

    let rules_may_have_changed = report.updated > 0 || filter_runtime_changed(&previous, &config);
    if config.enabled && rules_may_have_changed {
        if let Err(error) = state.apply_config_change(&previous, &config) {
            let failures = restore_filter_cache_updates(&state.data_dir, &merged.cache_updates)
                .err()
                .into_iter()
                .collect();
            return Err(state.restore_config_after_failure_with(
                &previous,
                was_running,
                error,
                failures,
            ));
        }
    } else if !config.enabled
        && let Err(error) = state.set_effective_summary(configured_rule_summary(&config))
    {
        let failures = restore_filter_cache_updates(&state.data_dir, &merged.cache_updates)
            .err()
            .into_iter()
            .collect();
        return Err(state.restore_config_after_failure_with(
            &previous,
            was_running,
            error,
            failures,
        ));
    }

    let status = match scope {
        FilterUpdateScope::AutomaticDueAt(_) => state.status_with_log_stats(false, false),
        _ => state.status(true),
    };
    Ok(FilterUpdateResult {
        status,
        updated: report.updated,
        failed: report.failed,
        cancelled: report.cancelled,
        message: report.message,
    })
}

pub(super) struct FilterUpdateStaging(pub(super) PathBuf);

impl FilterUpdateStaging {
    pub(super) fn new(data_dir: &std::path::Path) -> Result<Self, String> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = data_dir.join(format!("filter-update-{}-{nonce}", std::process::id()));
        std::fs::create_dir_all(&path)
            .map_err(|error| format!("创建清单更新临时目录失败：{error}"))?;
        Ok(Self(path))
    }
}

impl Drop for FilterUpdateStaging {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(super) struct FilterCacheUpdate {
    pub(super) id: String,
    pub(super) previous_content: Option<String>,
    pub(super) next_content: String,
}

pub(super) struct MergedFilterUpdate {
    pub(super) config: AppConfig,
    pub(super) cache_updates: Vec<FilterCacheUpdate>,
}

#[derive(Debug)]
pub(super) struct FilterCachePublishError {
    pub(super) cause: String,
    pub(super) rollback_failures: Vec<String>,
}

// 在运行状态锁内校验订阅身份并准备缓存变更，下载阶段不会改动正在使用的缓存。
pub(super) fn merge_filter_update(
    data_dir: &std::path::Path,
    staging: &std::path::Path,
    latest: &AppConfig,
    downloaded: &AppConfig,
) -> Result<MergedFilterUpdate, String> {
    let mut merged = latest.clone();
    let mut cache_updates = Vec::new();
    for filter in &mut merged.filters {
        let Some(result) = downloaded.filters.iter().find(|result| {
            result.id == filter.id && result.url == filter.url && result.enabled && filter.enabled
        }) else {
            continue;
        };
        if let Some(content) = config::read_filter_cache(staging, &filter.id)? {
            cache_updates.push(FilterCacheUpdate {
                id: filter.id.clone(),
                previous_content: config::read_filter_cache(data_dir, &filter.id)?,
                next_content: content,
            });
            let name = filter.name.clone();
            *filter = result.clone();
            filter.name = name;
        } else if result.last_error.is_some() {
            filter.last_error = result.last_error.clone();
        }
    }
    Ok(MergedFilterUpdate {
        config: merged,
        cache_updates,
    })
}

pub(super) fn publish_filter_cache_updates(
    data_dir: &std::path::Path,
    updates: &[FilterCacheUpdate],
) -> Result<(), FilterCachePublishError> {
    for (index, update) in updates.iter().enumerate() {
        if let Err(error) = config::write_filter_cache(data_dir, &update.id, &update.next_content) {
            return Err(FilterCachePublishError {
                cause: error,
                rollback_failures: restore_filter_cache_updates(data_dir, &updates[..index])
                    .err()
                    .into_iter()
                    .collect(),
            });
        }
    }
    Ok(())
}

pub(super) fn restore_filter_cache_updates(
    data_dir: &std::path::Path,
    updates: &[FilterCacheUpdate],
) -> Result<(), String> {
    let mut failures = Vec::new();
    for update in updates.iter().rev() {
        let result = match &update.previous_content {
            Some(content) => config::write_filter_cache(data_dir, &update.id, content),
            None => config::remove_filter_cache(data_dir, &update.id),
        };
        if let Err(error) = result {
            failures.push(error);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("；"))
    }
}

pub(crate) fn clear_filter_cache_blocking(
    state: Arc<AppState>,
) -> Result<FilterCacheClearResult, String> {
    let _runtime_guard = state
        .runtime_update_lock
        .lock()
        .map_err(|_| "DNS 运行状态更新任务异常".to_string())?;
    let stats = clear_rule_cache(&state.data_dir)?;

    let message = if stats.removed_files == 0 {
        "没有可清理的缓存".to_string()
    } else {
        format!(
            "已清理规则编译缓存（{}），远程黑名单和当前过滤规则继续生效",
            format_bytes(stats.removed_bytes)
        )
    };

    Ok(FilterCacheClearResult {
        status: state.status(true),
        removed_files: stats.removed_files,
        removed_bytes: stats.removed_bytes,
        message,
    })
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;

    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else {
        format!("{:.1} MB", bytes as f64 / MIB)
    }
}

/// 后台按 filter_update_interval_hours 仅更新已到期或从未成功更新的远程清单。
/// 成功后靠 last_updated 推进下一轮；失败时指数退避，避免网络故障期间频繁请求远端。
/// 更新成功后通过 on_updated 通知调用方（进程内运行的平台借此向前端推送事件）。
pub(crate) fn spawn_filter_auto_update<F>(state: Arc<AppState>, on_updated: F)
where
    F: Fn(&AppConfig) + Send + 'static,
{
    thread::spawn(move || {
        let mut backoff_until = 0_u64;
        let mut backoff_seconds = 0_u64;

        loop {
            thread::sleep(FILTER_AUTO_UPDATE_CHECK_INTERVAL);

            let now = unix_now();
            if now < backoff_until {
                continue;
            }
            let Ok(config) = state.current_config() else {
                continue;
            };
            if !config.use_filters {
                continue;
            }
            if !filters::has_due_filters(&config, now) {
                continue;
            }

            let update_complete = match update_due_filters_blocking(Arc::clone(&state), config, now)
            {
                Ok(result) => {
                    if let Ok(latest) = state.current_config() {
                        on_updated(&latest);
                    }
                    result.failed == 0
                }
                Err(_) => false,
            };
            if update_complete {
                backoff_seconds = 0;
                backoff_until = 0;
            } else {
                backoff_seconds = (backoff_seconds * 2).clamp(
                    FILTER_AUTO_UPDATE_MIN_BACKOFF_SECONDS,
                    FILTER_AUTO_UPDATE_MAX_BACKOFF_SECONDS,
                );
                backoff_until = now.saturating_add(backoff_seconds);
            }
        }
    });
}
