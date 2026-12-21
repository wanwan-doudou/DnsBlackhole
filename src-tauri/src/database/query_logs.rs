use super::*;

impl Database {
    #[cfg(test)]
    pub fn insert_query_events(&self, entries: &[QueryPersistenceEntry]) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }

        let timestamp = unix_now();
        let mut stats = PendingStatisticsBatch::default();
        stats.accumulate(entries, timestamp);
        self.insert_query_batch(entries, Some(&mut stats), timestamp)
    }

    /// 按需写入查询日志批次和/或跨批合并后的统计增量。
    /// 调用方可将日志落盘与统计落盘拆成不同节奏，显著降低统计表和二级索引的写放大。
    pub(crate) fn insert_query_batch(
        &self,
        log_entries: &[QueryPersistenceEntry],
        stats: Option<&mut PendingStatisticsBatch>,
        timestamp: u64,
    ) -> Result<(), String> {
        let has_logs = log_entries.iter().any(|entry| entry.persist_log);
        let has_stats = stats.as_ref().is_some_and(|batch| !batch.is_empty());
        if !has_logs && !has_stats {
            return Ok(());
        }

        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("创建查询数据批量写入事务失败：{e}"))?;
        {
            if has_logs {
                let mut insert_stmt = tx
                    .prepare(INSERT_QUERY_LOG_SQL)
                    .map_err(|e| format!("准备批量写入查询日志失败：{e}"))?;
                for entry in log_entries.iter().filter(|entry| entry.persist_log) {
                    execute_query_log_insert(
                        &mut insert_stmt,
                        &entry.entry,
                        entry.anonymize_client_ip,
                        timestamp,
                    )?;
                }
            }

            if let Some(stats_batch) = stats.as_ref().filter(|batch| !batch.is_empty()) {
                let mut statistics_stmt = tx
                    .prepare(UPSERT_HOURLY_STAT_SQL)
                    .map_err(|e| format!("准备批量写入小时统计失败：{e}"))?;
                let mut lifetime_statistics_stmt =
                    (self.statistics_retention_hours.load(Ordering::Relaxed) == 0)
                        .then(|| {
                            tx.prepare(UPSERT_LIFETIME_STAT_SQL)
                                .map_err(|e| format!("准备批量写入永久统计失败：{e}"))
                        })
                        .transpose()?;
                let observed_at = stats_batch.observed_at.max(timestamp);
                for (key, delta) in &stats_batch.deltas {
                    execute_hourly_stat_upsert(&mut statistics_stmt, key, delta)?;
                    if let Some(statement) = lifetime_statistics_stmt.as_mut() {
                        execute_lifetime_stat_upsert(statement, key, delta, observed_at)?;
                    }
                }
            }
        }
        tx.commit()
            .map_err(|e| format!("提交查询数据批量写入失败：{e}"))?;
        if let Some(stats_batch) = stats {
            stats_batch.clear();
        }
        self.maintain_wal_if_due(&conn);
        Ok(())
    }

    /// 批量追加安全事件增量；事务保证一个批次全部成功或全部回滚。
    pub fn append_security_events(&self, events: &[SecurityEvent]) -> Result<(), String> {
        if events.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("创建安全事件写入事务失败：{e}"))?;
        {
            let mut statement = tx
                .prepare(UPSERT_SECURITY_EVENT_SQL)
                .map_err(|e| format!("准备写入安全事件失败：{e}"))?;
            for event in events {
                statement
                    .execute(params![
                        security_event_type_to_db(event.event_type),
                        dns_transport_to_db(event.protocol),
                        event.client_ip,
                        event.reason,
                        u64_to_db_i64(event.first_seen_at, "安全事件首次时间")?,
                        u64_to_db_i64(event.last_seen_at, "安全事件末次时间")?,
                        u64_to_db_i64(event.count, "安全事件次数")?,
                    ])
                    .map_err(|e| format!("写入安全事件失败：{e}"))?;
            }
        }
        tx.commit()
            .map_err(|e| format!("提交安全事件写入失败：{e}"))?;
        Ok(())
    }

    /// 读取最近的安全事件，用于启动后回填内存队列。返回值按 last_seen_at 升序。
    pub fn recent_security_events(&self, limit: usize) -> Result<Vec<SecurityEvent>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut statement = conn
            .prepare(
                "SELECT event_type, protocol, client_ip, reason, first_seen_at, last_seen_at, count
                 FROM security_events
                 ORDER BY last_seen_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("准备读取安全事件失败：{e}"))?;
        let rows = statement
            .query_map(params![limit as i64], |row| {
                Ok(SecurityEvent {
                    event_type: security_event_type_from_db(&row.get::<_, String>(0)?),
                    protocol: dns_transport_from_db(&row.get::<_, String>(1)?),
                    client_ip: row.get(2)?,
                    reason: row.get(3)?,
                    first_seen_at: read_u64(row, 4)?,
                    last_seen_at: read_u64(row, 5)?,
                    count: read_u64(row, 6)?,
                })
            })
            .map_err(|e| format!("读取安全事件失败：{e}"))?;
        let mut events = Vec::new();
        for row in rows {
            events.push(row.map_err(|e| format!("解析安全事件失败：{e}"))?);
        }
        events.reverse();
        Ok(events)
    }

    pub(crate) fn prune_security_events(&self, since: u64) -> Result<(), String> {
        self.lock()?
            .execute(
                "DELETE FROM security_events WHERE last_seen_at < ?1",
                params![u64_to_db_i64(since, "安全事件清理时间戳")?],
            )
            .map_err(|error| format!("清理安全事件失败：{error}"))?;
        Ok(())
    }

    pub fn clear_security_events(&self) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute("DELETE FROM security_events", [])
            .map_err(|e| format!("清除安全事件失败：{e}"))?;
        Ok(())
    }

    #[cfg(test)]
    pub fn insert_query_logs(&self, entries: &[(QueryLogEntry, bool)]) -> Result<(), String> {
        let events = entries
            .iter()
            .map(|(entry, anonymize_client_ip)| QueryPersistenceEntry {
                entry: entry.clone(),
                anonymize_client_ip: *anonymize_client_ip,
                persist_log: true,
                persist_statistics: true,
                traffic_only: false,
            })
            .collect::<Vec<_>>();
        self.insert_query_events(&events)
    }

    pub fn clear_query_logs(&self) -> Result<(), String> {
        {
            let conn = self.lock()?;
            conn.execute("DELETE FROM query_logs", [])
                .map_err(|e| format!("清除查询日志失败：{e}"))?;
            conn.execute("DELETE FROM sqlite_sequence WHERE name = 'query_logs'", [])
                .map_err(|e| format!("重置查询日志序号失败：{e}"))?;
        }
        self.vacuum()
            .map_err(|e| format!("查询日志已清除，但回收磁盘空间失败：{e}"))
    }

    #[cfg(test)]
    pub fn query_logs(
        &self,
        retention_hours: u32,
        filter: &str,
        search: &str,
        page: u32,
        page_size: u32,
    ) -> Result<QueryLogPage, String> {
        self.query_logs_advanced(QueryLogQuery {
            retention_hours,
            hours: None,
            filter,
            search,
            domain: None,
            source: "all",
            query_type: "all",
            sort: "newest",
            cursor: None,
            page,
            page_size,
        })
    }

    pub fn query_logs_advanced(&self, query: QueryLogQuery<'_>) -> Result<QueryLogPage, String> {
        let QueryLogQuery {
            retention_hours,
            hours,
            filter,
            search,
            domain,
            source,
            query_type,
            sort,
            cursor,
            page,
            page_size,
        } = query;
        let effective_hours = match (retention_hours, hours) {
            (0, Some(requested)) => requested,
            (configured, Some(requested)) => configured.min(requested),
            (configured, None) => configured,
        };
        let since = if effective_hours == 0 {
            0
        } else {
            unix_now().saturating_sub(u64::from(effective_hours) * 3600)
        };
        let since_param = u64_to_db_i64(since, "查询日志起始时间戳")?;
        let filter_sql = match filter {
            "blocked" => " AND blocked = 1",
            "processed" => " AND blocked = 0 AND failed = 0",
            "failed" => " AND failed = 1",
            _ => "",
        };
        let source_sql = match source {
            "upstream" => " AND response_source = 'upstream'",
            "cache" => " AND response_source = 'cache'",
            "rewrite" => " AND response_source = 'rewrite'",
            "blocked" => " AND response_source = 'blocked'",
            "refused" => " AND response_source = 'refused'",
            "local_reverse" => " AND response_source = 'local_reverse'",
            _ => "",
        };
        let query_type_sql = match query_type {
            "a" => " AND query_type = 1",
            "aaaa" => " AND query_type = 28",
            "https" => " AND query_type = 65",
            "other" => " AND (query_type NOT IN (1, 28, 65) OR query_type IS NULL)",
            _ => "",
        };
        let order_sql = match sort {
            "oldest" => "timestamp ASC, id ASC",
            "slowest" => "processing_duration_ms DESC, timestamp DESC, id DESC",
            _ => "timestamp DESC, id DESC",
        };
        let cursor_mode = cursor.is_some();
        let cursor_position = parse_query_log_cursor(cursor, sort)?;
        let cursor_sql = cursor_position.map_or_else(String::new, |position| match sort {
            "oldest" => format!(
                " AND (timestamp > {} OR (timestamp = {} AND id > {}))",
                position.timestamp, position.timestamp, position.id
            ),
            _ => format!(
                " AND (timestamp < {} OR (timestamp = {} AND id < {}))",
                position.timestamp, position.timestamp, position.id
            ),
        });
        let search = search.trim();
        let domain = domain.map(str::trim).filter(|value| !value.is_empty());
        let query_logs_source = if search.is_empty()
            && source_sql.is_empty()
            && query_type_sql.is_empty()
            && order_sql == "timestamp DESC, id DESC"
        {
            match filter {
                "blocked" => "query_logs INDEXED BY idx_query_logs_blocked_timestamp",
                "processed" => "query_logs INDEXED BY idx_query_logs_processed_timestamp",
                "failed" => "query_logs INDEXED BY idx_query_logs_failed_timestamp",
                _ => "query_logs",
            }
        } else {
            "query_logs"
        };
        let use_search_index = query_log_search_is_indexable(search);
        let search_index_sql = if use_search_index {
            " AND id IN (
                SELECT rowid FROM query_logs_search WHERE domain LIKE :search
                UNION
                SELECT rowid FROM query_logs_search WHERE client_ip LIKE :search
                UNION
                SELECT rowid FROM query_logs_search WHERE upstream_server LIKE :search
                UNION
                SELECT rowid FROM query_logs_search WHERE error LIKE :search
             )"
        } else {
            ""
        };
        let search_sql = if search.is_empty() {
            ""
        } else {
            " AND (
                domain LIKE :search
                OR COALESCE(client_ip, '') LIKE :search
                OR COALESCE(upstream_server, '') LIKE :search
                OR COALESCE(error, '') LIKE :search
             )"
        };
        let base_where_sql = format!(
            "timestamp >= :since{search_index_sql}{search_sql} AND (:domain IS NULL OR domain = :domain COLLATE NOCASE){filter_sql}{source_sql}{query_type_sql}"
        );
        let page_where_sql = format!("{base_where_sql}{cursor_sql}");
        // 模糊搜索的候选集构建成本远高于普通时间索引分页。把总数作为窗口列
        // 随当前页一次算出，避免 COUNT 和列表查询各跑一遍四列 trigram 子查询。
        let total_window_sql = if use_search_index && cursor_position.is_none() {
            ", COUNT(*) OVER() AS matched_total"
        } else {
            ""
        };
        let sql = format!(
            "SELECT
                id,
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
                {total_window_sql}
             FROM {query_logs_source}
             WHERE {page_where_sql}
             ORDER BY {order_sql}
             LIMIT :limit OFFSET :offset"
        );
        let search_pattern = format!("%{search}%");
        let page = page.max(1);
        let page_size = page_size.clamp(20, 200);
        let limit = i64::from(page_size) + i64::from(cursor_mode);
        let offset = if cursor_mode {
            0
        } else {
            i64::from(page.saturating_sub(1)) * i64::from(page_size)
        };
        let conn = self.lock_read()?;
        let total_sql = format!("SELECT COUNT(*) FROM {query_logs_source} WHERE {base_where_sql}");
        let mut total = if use_search_index && cursor_position.is_none() {
            None
        } else {
            Some(
                if search.is_empty() {
                    conn.query_row(
                        &total_sql,
                        named_params! {
                            ":since": since_param,
                            ":domain": domain,
                        },
                        |row| read_u64(row, 0),
                    )
                } else {
                    conn.query_row(
                        &total_sql,
                        named_params! {
                            ":since": since_param,
                            ":search": search_pattern,
                            ":domain": domain,
                        },
                        |row| read_u64(row, 0),
                    )
                }
                .map_err(|e| format!("统计查询日志失败：{e}"))?,
            )
        };
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|e| format!("准备查询日志失败：{e}"))?;
        let mut rows = if search.is_empty() {
            stmt.query(named_params! {
                ":since": since_param,
                ":domain": domain,
                ":limit": limit,
                ":offset": offset,
            })
        } else {
            stmt.query(named_params! {
                ":since": since_param,
                ":search": search_pattern,
                ":domain": domain,
                ":limit": limit,
                ":offset": offset,
            })
        }
        .map_err(|e| format!("读取查询日志失败：{e}"))?;

        let mut records = Vec::new();
        while let Some(row) = rows
            .next()
            .map_err(|e| format!("读取查询日志行失败：{e}"))?
        {
            if total.is_none() {
                total = Some(read_u64(row, 24).map_err(|e| format!("读取日志总数失败：{e}"))?);
            }
            records.push(read_query_log_record(row).map_err(|e| format!("解析查询日志失败：{e}"))?);
        }
        let has_more = cursor_mode && records.len() > page_size as usize;
        if has_more {
            records.pop();
        }
        drop(rows);
        drop(stmt);
        // 页码超出最后一页时窗口查询没有返回行，补一次 COUNT 才能让前端纠正页码。
        let total = match total {
            Some(total) => total,
            None => conn
                .query_row(
                    &total_sql,
                    named_params! {
                        ":since": since_param,
                        ":search": search_pattern,
                        ":domain": domain,
                    },
                    |row| read_u64(row, 0),
                )
                .map_err(|e| format!("统计查询日志失败：{e}"))?,
        };
        let next_cursor = if has_more {
            records
                .last()
                .map(|record| encode_query_log_cursor(sort, record.timestamp, record.id))
        } else {
            None
        };
        Ok(QueryLogPage {
            records,
            total,
            page,
            page_size,
            next_cursor,
        })
    }
}

fn execute_query_log_insert(
    stmt: &mut rusqlite::Statement<'_>,
    entry: &QueryLogEntry,
    anonymize_client_ip: bool,
    timestamp: u64,
) -> Result<(), String> {
    let timestamp = u64_to_db_i64(timestamp, "查询日志时间戳")?;
    let upstream_duration_ms = optional_u64_to_db_i64(entry.upstream_duration_ms, "上游响应时间")?;
    let client_ip = stored_client_ip(entry, anonymize_client_ip);
    let response_answers = entry
        .response
        .as_ref()
        .map(|response| serde_json::to_string(&response.answers))
        .transpose()
        .map_err(|e| format!("序列化 DNS 响应记录失败：{e}"))?;

    stmt.execute(params![
        timestamp,
        entry.domain.as_str(),
        client_ip.as_deref(),
        bool_to_i64(entry.blocked),
        bool_to_i64(entry.forwarded),
        bool_to_i64(entry.failed),
        entry.upstream_server.as_deref(),
        upstream_duration_ms,
        entry.processing_duration_ms,
        entry.error.as_deref(),
        entry.matched_rule.as_deref(),
        entry.rule_source.as_deref(),
        entry.rule_type.as_deref(),
        bool_to_i64(entry.important_overrode),
        entry.allowlist_rule.as_deref(),
        i64::from(entry.query_type),
        i64::from(entry.query_class),
        entry.transport.as_str(),
        entry.response_source.as_str(),
        entry
            .response
            .as_ref()
            .map(|response| i64::from(response.code)),
        entry
            .response
            .as_ref()
            .map(|response| i64::from(response.answer_count)),
        response_answers.as_deref(),
        entry
            .response
            .as_ref()
            .map(|response| bool_to_i64(response.truncated)),
    ])
    .map_err(|e| format!("写入查询日志失败：{e}"))?;
    Ok(())
}

pub(super) fn stored_client_ip(entry: &QueryLogEntry, anonymize_client_ip: bool) -> Option<String> {
    entry.client_ip.as_deref().map(|ip| {
        if anonymize_client_ip {
            anonymize_ip(ip)
        } else {
            ip.to_string()
        }
    })
}

fn read_query_log_record(row: &Row<'_>) -> rusqlite::Result<QueryLogRecord> {
    let response_code = row.get::<_, Option<u8>>(20)?;
    let response_answer_count = row.get::<_, Option<u16>>(21)?.unwrap_or_default();
    let response_answers = row
        .get::<_, Option<String>>(22)?
        .and_then(|value| serde_json::from_str::<Vec<DnsResponseAnswer>>(&value).ok())
        .unwrap_or_default();
    let response_truncated = row.get::<_, Option<i64>>(23)?.unwrap_or_default() != 0;
    let response = response_code.map(|code| DnsResponseSummary {
        code,
        answer_count: response_answer_count,
        answers: response_answers,
        truncated: response_truncated,
    });

    Ok(QueryLogRecord {
        id: row.get(0)?,
        timestamp: read_u64(row, 1)?,
        domain: row.get(2)?,
        client_ip: row.get(3)?,
        blocked: row.get::<_, i64>(4)? != 0,
        forwarded: row.get::<_, i64>(5)? != 0,
        failed: row.get::<_, i64>(6)? != 0,
        upstream_server: row.get(7)?,
        upstream_duration_ms: read_optional_u64(row, 8)?,
        processing_duration_ms: row.get(9)?,
        error: row.get(10)?,
        matched_rule: row.get(11)?,
        rule_source: row.get(12)?,
        rule_type: row.get(13)?,
        important_overrode: row.get::<_, i64>(14)? != 0,
        allowlist_rule: row.get(15)?,
        query_type: row.get(16)?,
        query_class: row.get(17)?,
        transport: row.get(18)?,
        response_source: row.get(19)?,
        response,
    })
}

fn query_log_search_is_indexable(search: &str) -> bool {
    // trigram 至少需要三个字符。LIKE 中的通配符必须继续走原查询，否则会改变
    // 既有搜索语义；NUL 也回退给普通 LIKE 处理。
    search.chars().count() >= 3
        && !search
            .chars()
            .any(|character| matches!(character, '%' | '_' | '\0'))
}

#[derive(Clone, Copy)]
struct QueryLogCursorPosition {
    timestamp: i64,
    id: i64,
}

fn parse_query_log_cursor(
    cursor: Option<&str>,
    sort: &str,
) -> Result<Option<QueryLogCursorPosition>, String> {
    let Some(cursor) = cursor.map(str::trim).filter(|cursor| !cursor.is_empty()) else {
        return Ok(None);
    };
    if !matches!(sort, "newest" | "oldest") {
        return Err("当前排序方式不支持游标分页".into());
    }
    let mut parts = cursor.split(':');
    let version = parts.next();
    let cursor_sort = parts.next();
    let timestamp = parts.next();
    let id = parts.next();
    if version != Some("v1")
        || cursor_sort != Some(sort)
        || parts.next().is_some()
        || timestamp.is_none()
        || id.is_none()
    {
        return Err("查询日志分页游标无效或已过期".into());
    }
    let timestamp = timestamp
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value >= 0)
        .ok_or_else(|| "查询日志分页游标时间戳无效".to_string())?;
    let id = id
        .and_then(|value| value.parse::<i64>().ok())
        .filter(|value| *value >= 0)
        .ok_or_else(|| "查询日志分页游标记录 ID 无效".to_string())?;
    Ok(Some(QueryLogCursorPosition { timestamp, id }))
}

fn encode_query_log_cursor(sort: &str, timestamp: u64, id: i64) -> String {
    format!("v1:{sort}:{timestamp}:{id}")
}
