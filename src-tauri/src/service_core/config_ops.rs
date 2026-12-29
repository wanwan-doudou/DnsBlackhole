use super::*;

pub(crate) fn configured_rule_summary(config: &AppConfig) -> RuleSummary {
    if !config.use_filters {
        return RuleSummary::default();
    }

    let mut summary = dns::summarize_rules(&config.blacklist);
    for filter in config.filters.iter().filter(|filter| filter.enabled) {
        let block_rules = if filter.block_rule_count == 0
            && filter.allow_rule_count == 0
            && filter.rule_count > 0
        {
            filter.rule_count
        } else {
            filter.block_rule_count
        };
        summary.block_rules = summary.block_rules.saturating_add(block_rules);
        summary.allow_rules = summary.allow_rules.saturating_add(filter.allow_rule_count);
        summary.ignored_rules = summary
            .ignored_rules
            .saturating_add(filter.ignored_rule_count);
        summary.ignored_comment_rules = summary
            .ignored_comment_rules
            .saturating_add(filter.ignored_comment_count);
        summary.ignored_regex_rules = summary
            .ignored_regex_rules
            .saturating_add(filter.ignored_regex_count);
        summary.ignored_unsupported_rules = summary
            .ignored_unsupported_rules
            .saturating_add(filter.ignored_unsupported_count);
        summary.ignored_invalid_rules = summary
            .ignored_invalid_rules
            .saturating_add(filter.ignored_invalid_count);
    }
    summary
}

pub(crate) fn filter_runtime_changed(previous: &AppConfig, next: &AppConfig) -> bool {
    previous.use_filters != next.use_filters
        || previous.filters.len() != next.filters.len()
        || previous
            .filters
            .iter()
            .zip(&next.filters)
            .any(|(previous, next)| {
                // 规则来源标记里只有清单 ID，改名不改变规则内容，不必重建。
                previous.id != next.id || previous.enabled != next.enabled
            })
        || previous.blacklist != next.blacklist
        || previous.blocking_mode != next.blocking_mode
        || previous.blocking_response_ttl != next.blocking_response_ttl
        || previous.blocking_custom_ipv4 != next.blocking_custom_ipv4
        || previous.blocking_custom_ipv6 != next.blocking_custom_ipv6
        || previous.rebinding_protection_enabled != next.rebinding_protection_enabled
        || previous.rebinding_allowed_domains != next.rebinding_allowed_domains
        || previous.cname_cloaking_enabled != next.cname_cloaking_enabled
        || previous.dns_rewrites != next.dns_rewrites
        || previous.system_hosts_enabled != next.system_hosts_enabled
        || previous.client_filtering_rules != next.client_filtering_rules
        || previous.client_policy_groups != next.client_policy_groups
        || previous.family_safe_search != next.family_safe_search
        || previous.family_blocked_services != next.family_blocked_services
        || previous.query_log_ignored_domains != next.query_log_ignored_domains
        || previous.statistics_ignored_domains != next.statistics_ignored_domains
}

/// 判断配置差异是否触及 DNS 服务的结构性参数（监听、上游、访问控制、缓存等）。
/// 规则、清单、重写、拦截模式、日志忽略等过滤类字段支持热替换，不在比较范围内。
pub(crate) fn needs_dns_restart(previous: &AppConfig, next: &AppConfig) -> bool {
    previous.listen_host != next.listen_host
        || previous.listen_port != next.listen_port
        || previous.listen_ipv6 != next.listen_ipv6
        || previous.listen_ipv6_host != next.listen_ipv6_host
        || previous.upstream_dns != next.upstream_dns
        || previous.fallback_dns != next.fallback_dns
        || previous.bootstrap_dns != next.bootstrap_dns
        || previous.upstream_mode != next.upstream_mode
        || previous.dnssec_enabled != next.dnssec_enabled
        || previous.domain_upstream_rules != next.domain_upstream_rules
        || previous.client_upstream_rules != next.client_upstream_rules
        || previous.allow_insecure_http != next.allow_insecure_http
        || previous.allowed_clients != next.allowed_clients
        || previous.blocked_clients != next.blocked_clients
        || previous.rate_limit_per_second != next.rate_limit_per_second
        || previous.refuse_any != next.refuse_any
        || previous.private_reverse_dns_enabled != next.private_reverse_dns_enabled
        || previous.query_log_enabled != next.query_log_enabled
        || previous.statistics_enabled != next.statistics_enabled
        || previous.anonymize_client_ip != next.anonymize_client_ip
        || previous.dns_cache_enabled != next.dns_cache_enabled
        || previous.dns_cache_size != next.dns_cache_size
        || previous.dns_cache_min_ttl != next.dns_cache_min_ttl
        || previous.dns_cache_max_ttl != next.dns_cache_max_ttl
        || previous.dns_cache_optimistic != next.dns_cache_optimistic
        || previous.dns_cache_optimistic_max_stale_seconds
            != next.dns_cache_optimistic_max_stale_seconds
        || previous.dns_cache_prefetch_enabled != next.dns_cache_prefetch_enabled
        || previous.dns_cache_prefetch_hit_threshold != next.dns_cache_prefetch_hit_threshold
        || previous.monitoring_api_enabled != next.monitoring_api_enabled
        || previous.monitoring_api_listen_host != next.monitoring_api_listen_host
        || previous.monitoring_api_port != next.monitoring_api_port
        || previous.monitoring_api_token != next.monitoring_api_token
}

/// 保存配置并按需热替换或重启 DNS。开机自启等 GUI 侧系统集成由调用方处理。
pub(crate) fn save_config_blocking(
    state: Arc<AppState>,
    config: impl config::SubmittedConfig,
) -> Result<RuntimeStatus, String> {
    let guard = state.lock_config_update()?;
    save_config_locked(&state, config, &guard)
}

pub(super) fn save_config_locked(
    state: &Arc<AppState>,
    submission: impl config::SubmittedConfig,
    guard: &ConfigUpdateGuard<'_>,
) -> Result<RuntimeStatus, String> {
    save_config_locked_with_commit(state, submission, guard, || {})
}

pub(super) fn save_config_locked_with_commit(
    state: &Arc<AppState>,
    submission: impl config::SubmittedConfig,
    guard: &ConfigUpdateGuard<'_>,
    on_commit: impl FnOnce(),
) -> Result<RuntimeStatus, String> {
    let previous = state.current_config()?;
    let config = submission.prepare(&previous)?;
    config.validate()?;
    guard.validate(state, &config)?;
    let filter_changed = filter_runtime_changed(&previous, &config);
    let restart_required = needs_dns_restart(&previous, &config);
    let start_required =
        config.enabled && (!previous.enabled || restart_required || state.server_needs_start()?);
    let was_running = !state.server_needs_start()?;
    let old_monitor_occupies_new_dns_port =
        previous.monitoring_api_enabled && previous.monitoring_api_port == config.listen_port;
    let can_preflight_dns_listeners = start_required
        && (!was_running
            || (previous.listen_port != config.listen_port && !old_monitor_occupies_new_dns_port));
    if can_preflight_dns_listeners {
        DnsServer::preflight_listeners(&config)
            .map_err(|error| format!("新配置监听条件预检失败：{error}；原配置及服务未更改"))?;
    }
    state.database.save_config(&config)?;
    if let Err(error) = state.replace_config(config.clone()) {
        return Err(state.restore_config_after_failure(&previous, was_running, error));
    }

    let applied = (|| {
        if !config.enabled {
            state.stop_current()?;
            if filter_changed {
                state.set_effective_summary(configured_rule_summary(&config))?;
            }
            state.set_error(None);
        } else if filter_changed || start_required {
            state.apply_config_change(&previous, &config)?;
        } else {
            state.set_error(None);
        }
        Ok::<(), String>(())
    })();
    if let Err(error) = applied {
        return Err(state.restore_config_after_failure(&previous, was_running, error));
    }
    state.commit_config(config.clone())?;
    // 后续会话清理即使报错，也不能抹掉配置已经提交的事实。
    on_commit();

    // 开启 Secure 后，旧 Cookie 仍然没有 Secure 属性，继续保留旧会话会让这个开关
    // 名不副实。清掉现有会话，下一次登录会按新配置签发 Cookie。
    #[cfg(any(
        all(feature = "web-admin", target_os = "linux"),
        all(test, feature = "web-admin")
    ))]
    if config.web_admin_secure_cookie && !previous.web_admin_secure_cookie {
        crate::web_auth::invalidate_sessions(state).map_err(|failure| failure.message())?;
    }

    // 新窗口会立即用于所有查询；物理删除和 VACUUM 放到后台，避免保存配置卡住数秒。
    if config.security_event_retention_hours < previous.security_event_retention_hours
        || config.query_log_retention_hours < previous.query_log_retention_hours
        || statistics_retention_was_shortened(
            previous.statistics_retention_hours,
            config.statistics_retention_hours,
        )
    {
        spawn_database_maintenance_now(Arc::clone(state));
    }

    state.invalidate_log_stats_cache();
    Ok(state.status(true))
}

fn statistics_retention_was_shortened(previous: u32, next: u32) -> bool {
    next != 0 && (previous == 0 || next < previous)
}
