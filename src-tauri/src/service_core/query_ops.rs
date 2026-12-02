use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) fn query_logs_blocking(
    state: Arc<AppState>,
    filter: Option<String>,
    search: Option<String>,
    domain: Option<String>,
    hours: Option<u32>,
    source: Option<String>,
    query_type: Option<String>,
    sort: Option<String>,
    cursor: Option<String>,
    page: Option<u32>,
    page_size: Option<u32>,
) -> Result<QueryLogPage, String> {
    let config = state.current_config()?;
    if !config.query_log_enabled {
        return Ok(QueryLogPage {
            records: Vec::new(),
            total: 0,
            page: page.unwrap_or(1).max(1),
            page_size: page_size.unwrap_or(50).clamp(20, 200),
            next_cursor: None,
        });
    }

    state.database.query_logs_advanced(QueryLogQuery {
        retention_hours: config.query_log_retention_hours,
        hours,
        filter: filter.as_deref().unwrap_or("all"),
        search: search.as_deref().unwrap_or(""),
        domain: domain.as_deref(),
        source: source.as_deref().unwrap_or("all"),
        query_type: query_type.as_deref().unwrap_or("all"),
        sort: sort.as_deref().unwrap_or("newest"),
        cursor: cursor.as_deref(),
        page: page.unwrap_or(1),
        page_size: page_size.unwrap_or(50),
    })
}

fn clear_persisted_query_data(state: &AppState, target: dns::ClearQueryData) -> Result<(), String> {
    let _runtime = state
        .runtime_update_lock
        .lock()
        .map_err(|_| "DNS 运行状态更新任务异常".to_string())?;
    let server = state
        .server
        .lock()
        .map_err(|_| "读取 DNS 服务状态失败".to_string())?;
    match server.as_ref() {
        Some(server) => server.clear_persisted(&state.database, target),
        None => target.clear(&state.database),
    }?;
    if matches!(target, dns::ClearQueryData::Statistics)
        && !state.current_config()?.statistics_enabled
    {
        state
            .stats
            .lock()
            .map_err(|_| "读取内存统计失败".to_string())?
            .clear_dashboard();
    }
    Ok(())
}

pub(crate) fn clear_query_logs_blocking(state: &AppState) -> Result<RuntimeStatus, String> {
    clear_persisted_query_data(state, dns::ClearQueryData::Logs)?;
    Ok(state.status_with_log_stats(true, true))
}

pub(crate) fn clear_statistics_blocking(state: &AppState) -> Result<RuntimeStatus, String> {
    clear_persisted_query_data(state, dns::ClearQueryData::Statistics)?;
    state.invalidate_log_stats_cache();
    Ok(state.status_with_log_stats(true, true))
}

pub(crate) fn clear_security_events_blocking(state: &AppState) -> Result<RuntimeStatus, String> {
    let _runtime_guard = state
        .runtime_update_lock
        .lock()
        .map_err(|_| "DNS 运行状态更新任务异常".to_string())?;
    let mut stats = state
        .stats
        .lock()
        .map_err(|_| "读取安全事件失败".to_string())?;
    dns::flush_security_events(&stats)?;
    state.database.clear_security_events()?;
    stats.security_events.clear();
    drop(stats);
    Ok(state.status_with_log_stats(true, true))
}

pub(crate) fn apply_query_log_rule_blocking(
    state: Arc<AppState>,
    domain: String,
    action: String,
    target: Option<String>,
) -> Result<QueryLogRuleActionResult, String> {
    let domain = config::normalize_hostname(&domain)
        .ok_or_else(|| "查询日志中的域名无效，无法创建规则".to_string())?;
    let guard = state.lock_config_update()?;
    let mut next = state.current_config()?;
    let previous_blacklist = next.blacklist.clone();
    let previous_rewrites = next.dns_rewrites.clone();

    next.blacklist = remove_exact_domain_rules(&next.blacklist, &domain);
    next.dns_rewrites = remove_exact_dns_rewrites(&next.dns_rewrites, &domain);
    let message = match action.as_str() {
        "block" => {
            append_config_line(&mut next.blacklist, &format!("||{domain}^"));
            format!("已拦截 {domain}")
        }
        "allow" => {
            append_config_line(&mut next.blacklist, &format!("@@||{domain}^"));
            format!("已放行 {domain}")
        }
        "rewrite" => {
            let target = target.unwrap_or_default();
            let target = target.trim();
            target
                .parse::<IpAddr>()
                .map_err(|_| "DNS 重写目标必须是有效的 IPv4 或 IPv6 地址".to_string())?;
            append_config_line(&mut next.dns_rewrites, &format!("{domain} {target}"));
            format!("已将 {domain} 重写到 {target}")
        }
        _ => return Err("不支持的查询日志快捷操作".to_string()),
    };

    let changed = next.blacklist != previous_blacklist || next.dns_rewrites != previous_rewrites;
    let status = if changed {
        save_config_locked(&state, next.clone(), &guard)?
    } else {
        state.status(false)
    };
    Ok(QueryLogRuleActionResult {
        status,
        config: next,
        changed,
        message,
    })
}

pub(crate) fn run_dns_diagnostic_blocking(
    state: &AppState,
    domain: String,
    query_type: String,
    client_ip: Option<String>,
) -> Result<DnsDiagnosticReport, String> {
    let config = state.current_config()?;
    let filter = state.active_filter_runtime();
    let protection_paused =
        active_pause_deadline(&state.protection_paused_until, unix_now()).is_some();
    dns::run_dns_diagnostic(
        &config,
        filter.as_deref(),
        protection_paused,
        &domain,
        &query_type,
        client_ip.as_deref(),
    )
}

fn remove_exact_domain_rules(raw: &str, domain: &str) -> String {
    let block = format!("||{domain}^");
    let allow = format!("@@||{domain}^");
    raw.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.eq_ignore_ascii_case(&block) && !trimmed.eq_ignore_ascii_case(&allow)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn remove_exact_dns_rewrites(raw: &str, domain: &str) -> String {
    raw.lines()
        .filter(|line| {
            config::dns_rewrite_line(line)
                .and_then(|content| content.split_whitespace().next())
                .is_none_or(|candidate| !candidate.eq_ignore_ascii_case(domain))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn append_config_line(raw: &mut String, line: &str) {
    if !raw.is_empty() && !raw.ends_with('\n') {
        raw.push('\n');
    }
    raw.push_str(line);
}

pub(crate) fn diagnose_dns(
    state: &AppState,
    request: dns::TraceRequest,
) -> Result<dns::EnhancedDnsDiagnosticReport, String> {
    let (config, filter, cache, live, paused) = {
        let _guard = state
            .runtime_update_lock
            .lock()
            .map_err(|_| "DNS 运行状态锁已损坏")?;
        let config = state.current_config()?;
        let server = state.server.lock().map_err(|_| "DNS 运行状态不可读")?;
        let live = server
            .as_ref()
            .filter(|s| !s.has_finished_threads())
            .and_then(DnsServer::trace_upstreams);
        let filter = server
            .as_ref()
            .map(|s| current_filter_runtime(&s.filter_runtime_handle()));
        let cache = server.as_ref().and_then(DnsServer::cache_handle);
        (
            config,
            filter,
            cache,
            live,
            active_pause_deadline(&state.protection_paused_until, unix_now()).is_some(),
        )
    };
    let filter = filter.unwrap_or_else(|| {
        Arc::new(build_filter_runtime_with_rules(
            &config,
            load_or_compile_rules(&state.data_dir, &config).rules,
        ))
    });
    dns::trace(
        &config,
        &filter,
        cache.as_deref(),
        live.as_ref(),
        paused,
        request,
    )
}
