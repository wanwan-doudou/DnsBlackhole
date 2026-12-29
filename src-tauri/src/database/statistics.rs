use super::*;

impl Database {
    pub fn clear_statistics(&self) -> Result<(), String> {
        {
            let mut conn = self.lock()?;
            let tx = conn
                .transaction()
                .map_err(|e| format!("创建统计数据清除事务失败：{e}"))?;
            tx.execute_batch(
                "
                DELETE FROM statistics_hourly;
                DELETE FROM dashboard_summary_stats;
                DELETE FROM query_log_minute_stats;
                DELETE FROM query_log_domain_stats;
                DELETE FROM query_log_upstream_stats;
                DELETE FROM query_log_client_stats;
                DELETE FROM query_log_blocklist_stats;
                ",
            )
            .map_err(|e| format!("清除统计数据失败：{e}"))?;
            mark_hourly_statistics_initialized(&tx)?;
            tx.commit()
                .map_err(|e| format!("提交统计数据清除失败：{e}"))?;
        }
        self.vacuum()
            .map_err(|e| format!("统计数据已清除，但回收磁盘空间失败：{e}"))
    }

    pub fn log_stats(&self, retention_hours: u32) -> Result<LogStats, String> {
        let since_hour = if retention_hours == 0 {
            0
        } else {
            unix_now().saturating_sub(u64::from(retention_hours) * 3600) / 3600
        };
        // 全部历史模式走 `dashboard_summary_stats` 预汇总，单连接十毫秒内即可完成，
        // 避免为此反复打开 4 条只读连接并派生 4 个线程。
        if since_hour > 0
            && let Some(path) = self.read_path.as_ref()
        {
            let _read_guard = self
                .read_gate
                .read()
                .map_err(|_| "数据库读取门闩已损坏".to_string())?;
            let read_conns = (0..READ_CONNECTION_POOL_SIZE)
                .map(|_| open_read_connection(path).map(Mutex::new))
                .collect::<Result<Vec<_>, _>>()?;
            return parallel_log_stats(&read_conns, since_hour);
        }
        let conn = self.lock_read()?;
        log_stats_with_connection(&conn, since_hour)
    }
}

fn log_stats_with_connection(conn: &Connection, since_hour: u64) -> Result<LogStats, String> {
    let totals = total_log_counts(conn, since_hour)?;
    let (query_domains, blocked_domains, domain_traffic) = grouped_domain_stats(conn, since_hour)?;
    let (client_requests, client_blocked, client_traffic) = grouped_client_stats(conn, since_hour)?;
    Ok(LogStats {
        queries: totals.queries,
        blocked: totals.blocked,
        forwarded: totals.forwarded,
        failed: totals.failed,
        cache_hits: totals.cache_hits,
        cache_misses: totals.cache_misses,
        query_domains,
        blocked_domains,
        client_requests,
        client_blocked,
        blocklist_hits: blocklist_hit_counts(conn, since_hour)?,
        traffic: traffic_buckets(conn)?,
        traffic_totals: totals.traffic,
        domain_traffic,
        client_traffic,
        upstream_requests: upstream_request_counts(conn, since_hour)?,
        upstream_avg_latency: upstream_avg_latency(conn, since_hour)?,
        dashboard_started_at: totals.started_at,
        dashboard_ended_at: totals.ended_at,
    })
}

fn parallel_log_stats(
    read_conns: &[Mutex<Connection>],
    since_hour: u64,
) -> Result<LogStats, String> {
    std::thread::scope(|scope| {
        let totals_conn = &read_conns[0];
        let domains_conn = &read_conns[1];
        let clients_conn = &read_conns[2];
        let upstreams_conn = &read_conns[3];

        let totals = scope.spawn(move || {
            let conn = totals_conn
                .lock()
                .map_err(|_| "数据库统计连接已损坏".to_string())?;
            Ok::<_, String>((
                total_log_counts(&conn, since_hour)?,
                traffic_buckets(&conn)?,
            ))
        });
        let domains = scope.spawn(move || {
            let conn = domains_conn
                .lock()
                .map_err(|_| "数据库域名排行连接已损坏".to_string())?;
            grouped_domain_stats(&conn, since_hour)
        });
        let clients = scope.spawn(move || {
            let conn = clients_conn
                .lock()
                .map_err(|_| "数据库客户端排行连接已损坏".to_string())?;
            let (client_requests, client_blocked, client_traffic) =
                grouped_client_stats(&conn, since_hour)?;
            Ok::<_, String>((
                client_requests,
                client_blocked,
                blocklist_hit_counts(&conn, since_hour)?,
                client_traffic,
            ))
        });
        let upstreams = scope.spawn(move || {
            let conn = upstreams_conn
                .lock()
                .map_err(|_| "数据库上游排行连接已损坏".to_string())?;
            Ok::<_, String>((
                upstream_request_counts(&conn, since_hour)?,
                upstream_avg_latency(&conn, since_hour)?,
            ))
        });

        let (totals, traffic) = totals
            .join()
            .map_err(|_| "数据库统计线程异常".to_string())??;
        let (query_domains, blocked_domains, domain_traffic) = domains
            .join()
            .map_err(|_| "数据库域名排行线程异常".to_string())??;
        let (client_requests, client_blocked, blocklist_hits, client_traffic) =
            clients
                .join()
                .map_err(|_| "数据库客户端排行线程异常".to_string())??;
        let (upstream_requests, upstream_avg_latency) = upstreams
            .join()
            .map_err(|_| "数据库上游排行线程异常".to_string())??;

        Ok(LogStats {
            queries: totals.queries,
            blocked: totals.blocked,
            forwarded: totals.forwarded,
            failed: totals.failed,
            cache_hits: totals.cache_hits,
            cache_misses: totals.cache_misses,
            query_domains,
            blocked_domains,
            client_requests,
            client_blocked,
            blocklist_hits,
            traffic,
            traffic_totals: totals.traffic,
            domain_traffic,
            client_traffic,
            upstream_requests,
            upstream_avg_latency,
            dashboard_started_at: totals.started_at,
            dashboard_ended_at: totals.ended_at,
        })
    })
}

fn read_dashboard_totals(row: &Row<'_>) -> rusqlite::Result<DashboardTotals> {
    Ok(DashboardTotals {
        queries: read_u64(row, 0)?,
        blocked: read_u64(row, 1)?,
        forwarded: read_u64(row, 2)?,
        failed: read_u64(row, 3)?,
        traffic: TrafficTotals {
            client_bytes_in: read_u64(row, 4)?,
            client_bytes_out: read_u64(row, 5)?,
            upstream_bytes_out: read_u64(row, 6)?,
            upstream_bytes_in: read_u64(row, 7)?,
            cache_saved_bytes: read_u64(row, 8)?,
        },
        cache_hits: read_u64(row, 9)?,
        cache_misses: read_u64(row, 10)?,
        started_at: read_optional_u64(row, 11)?,
        ended_at: read_optional_u64(row, 12)?,
    })
}

fn total_log_counts(conn: &Connection, since_hour: u64) -> Result<DashboardTotals, String> {
    if since_hour == 0 {
        return conn
            .query_row(
                "SELECT queries, blocked, forwarded, failed,
                        client_bytes_in, client_bytes_out,
                        upstream_bytes_out, upstream_bytes_in, cache_saved_bytes,
                        cache_hits, cache_misses,
                        first_seen_at, last_seen_at
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'total' AND value = ''",
                [],
                read_dashboard_totals,
            )
            .optional()
            .map(|counts| counts.unwrap_or_default())
            .map_err(|e| format!("读取永久累计统计失败：{e}"));
    }
    let since = u64_to_db_i64(since_hour, "统计起始小时")?;
    conn.query_row(
        "SELECT
            COALESCE(SUM(queries), 0),
            COALESCE(SUM(blocked), 0),
            COALESCE(SUM(forwarded), 0),
            COALESCE(SUM(failed), 0),
            COALESCE(SUM(client_bytes_in), 0),
            COALESCE(SUM(client_bytes_out), 0),
            COALESCE(SUM(upstream_bytes_out), 0),
            COALESCE(SUM(upstream_bytes_in), 0),
            COALESCE(SUM(cache_saved_bytes), 0),
            COALESCE(SUM(cache_hits), 0),
            COALESCE(SUM(cache_misses), 0),
            MIN(hour) * 3600,
            MAX(hour) * 3600
         FROM statistics_hourly
         WHERE dimension = 'total' AND value = '' AND hour >= ?1",
        params![since],
        read_dashboard_totals,
    )
    .map_err(|e| format!("读取仪表盘累计统计失败：{e}"))
}

pub(super) fn accumulate_hourly_stats(
    stats: &mut HashMap<HourlyStatKey, StatDelta>,
    entries: &[QueryPersistenceEntry],
    timestamp: u64,
) -> bool {
    let hour = timestamp / 3600;
    let mut had_any = false;
    for persisted in entries.iter().filter(|entry| entry.persist_statistics) {
        had_any = true;
        let entry = &persisted.entry;
        let traffic = entry.traffic;
        let count_query = !persisted.traffic_only;
        add_stat_delta(
            stats,
            HourlyStatKey {
                hour,
                dimension: "total",
                value: String::new(),
            },
            StatDelta {
                queries: u64::from(count_query),
                blocked: u64::from(entry.blocked && count_query),
                forwarded: u64::from(entry.forwarded && count_query),
                failed: u64::from(entry.failed && count_query),
                cache_hits: u64::from(
                    count_query && entry.cache_outcome == CacheLookupOutcome::Hit,
                ),
                cache_misses: u64::from(
                    count_query && entry.cache_outcome == CacheLookupOutcome::Miss,
                ),
                traffic,
                ..StatDelta::default()
            },
        );
        // 后台缓存刷新没有真实客户端，除流量外不参与任何排行。
        if persisted.traffic_only {
            continue;
        }
        add_stat_delta(
            stats,
            HourlyStatKey {
                hour,
                dimension: "domain",
                value: entry.domain.clone(),
            },
            StatDelta {
                queries: 1,
                blocked: u64::from(entry.blocked),
                traffic,
                ..StatDelta::default()
            },
        );

        if let Some(client_ip) = stored_client_ip(entry, persisted.anonymize_client_ip)
            && !client_ip.is_empty()
        {
            add_stat_delta(
                stats,
                HourlyStatKey {
                    hour,
                    dimension: "client",
                    value: client_ip,
                },
                StatDelta {
                    queries: 1,
                    blocked: u64::from(entry.blocked),
                    traffic,
                    ..StatDelta::default()
                },
            );
        }

        if entry.forwarded
            && let Some(upstream_server) = entry.upstream_server.as_deref()
        {
            add_stat_delta(
                stats,
                HourlyStatKey {
                    hour,
                    dimension: "upstream",
                    value: upstream_server.to_string(),
                },
                StatDelta {
                    requests: 1,
                    latency_total_ms: entry.upstream_duration_ms.unwrap_or_default(),
                    latency_samples: u64::from(entry.upstream_duration_ms.is_some()),
                    ..StatDelta::default()
                },
            );
        }

        if entry.blocked {
            let rule_source = entry
                .rule_source
                .as_deref()
                .filter(|source| !source.is_empty())
                .unwrap_or("未知来源");
            add_stat_delta(
                stats,
                HourlyStatKey {
                    hour,
                    dimension: "blocklist",
                    value: rule_source.to_string(),
                },
                StatDelta {
                    blocked: 1,
                    ..StatDelta::default()
                },
            );
        }
    }
    had_any
}

fn add_stat_delta(
    stats: &mut HashMap<HourlyStatKey, StatDelta>,
    key: HourlyStatKey,
    delta: StatDelta,
) {
    let current = stats.entry(key).or_default();
    current.queries = current.queries.saturating_add(delta.queries);
    current.blocked = current.blocked.saturating_add(delta.blocked);
    current.forwarded = current.forwarded.saturating_add(delta.forwarded);
    current.failed = current.failed.saturating_add(delta.failed);
    current.requests = current.requests.saturating_add(delta.requests);
    current.latency_total_ms = current
        .latency_total_ms
        .saturating_add(delta.latency_total_ms);
    current.latency_samples = current
        .latency_samples
        .saturating_add(delta.latency_samples);
    current.cache_hits = current.cache_hits.saturating_add(delta.cache_hits);
    current.cache_misses = current.cache_misses.saturating_add(delta.cache_misses);
    let traffic = &mut current.traffic;
    traffic.client_bytes_in = traffic
        .client_bytes_in
        .saturating_add(delta.traffic.client_bytes_in);
    traffic.client_bytes_out = traffic
        .client_bytes_out
        .saturating_add(delta.traffic.client_bytes_out);
    traffic.upstream_bytes_out = traffic
        .upstream_bytes_out
        .saturating_add(delta.traffic.upstream_bytes_out);
    traffic.upstream_bytes_in = traffic
        .upstream_bytes_in
        .saturating_add(delta.traffic.upstream_bytes_in);
    traffic.cache_saved_bytes = traffic
        .cache_saved_bytes
        .saturating_add(delta.traffic.cache_saved_bytes);
}

pub(super) fn execute_hourly_stat_upsert(
    statement: &mut rusqlite::Statement<'_>,
    key: &HourlyStatKey,
    delta: &StatDelta,
) -> Result<(), String> {
    statement
        .execute(params![
            u64_to_db_i64(key.hour, "统计小时")?,
            key.dimension,
            key.value,
            u64_to_db_i64(delta.queries, "统计查询数")?,
            u64_to_db_i64(delta.blocked, "统计拦截数")?,
            u64_to_db_i64(delta.forwarded, "统计转发数")?,
            u64_to_db_i64(delta.failed, "统计失败数")?,
            u64_to_db_i64(delta.requests, "统计上游请求数")?,
            u64_to_db_i64(delta.latency_total_ms, "统计上游总耗时")?,
            u64_to_db_i64(delta.latency_samples, "统计上游耗时样本数")?,
            u64_to_db_i64(delta.traffic.client_bytes_in, "统计客户端上行字节")?,
            u64_to_db_i64(delta.traffic.client_bytes_out, "统计客户端下行字节")?,
            u64_to_db_i64(delta.traffic.upstream_bytes_out, "统计上游发送字节")?,
            u64_to_db_i64(delta.traffic.upstream_bytes_in, "统计上游接收字节")?,
            u64_to_db_i64(delta.traffic.cache_saved_bytes, "统计缓存节省字节")?,
            u64_to_db_i64(delta.cache_hits, "统计缓存命中数")?,
            u64_to_db_i64(delta.cache_misses, "统计缓存未命中数")?,
        ])
        .map_err(|e| format!("写入小时统计失败：{e}"))?;
    Ok(())
}

pub(super) fn execute_lifetime_stat_upsert(
    statement: &mut rusqlite::Statement<'_>,
    key: &HourlyStatKey,
    delta: &StatDelta,
    observed_at: u64,
) -> Result<(), String> {
    statement
        .execute(params![
            key.dimension,
            key.value,
            u64_to_db_i64(delta.queries, "永久统计查询数")?,
            u64_to_db_i64(delta.blocked, "永久统计拦截数")?,
            u64_to_db_i64(delta.forwarded, "永久统计转发数")?,
            u64_to_db_i64(delta.failed, "永久统计失败数")?,
            u64_to_db_i64(delta.requests, "永久统计上游请求数")?,
            u64_to_db_i64(delta.latency_total_ms, "永久统计上游总耗时")?,
            u64_to_db_i64(delta.latency_samples, "永久统计上游耗时样本数")?,
            u64_to_db_i64(delta.traffic.client_bytes_in, "永久统计客户端上行字节")?,
            u64_to_db_i64(delta.traffic.client_bytes_out, "永久统计客户端下行字节")?,
            u64_to_db_i64(delta.traffic.upstream_bytes_out, "永久统计上游发送字节")?,
            u64_to_db_i64(delta.traffic.upstream_bytes_in, "永久统计上游接收字节")?,
            u64_to_db_i64(delta.traffic.cache_saved_bytes, "永久统计缓存节省字节")?,
            u64_to_db_i64(delta.cache_hits, "永久统计缓存命中数")?,
            u64_to_db_i64(delta.cache_misses, "永久统计缓存未命中数")?,
            u64_to_db_i64(observed_at, "永久统计观测时间")?,
        ])
        .map_err(|e| format!("写入永久统计失败：{e}"))?;
    Ok(())
}
