use super::*;

pub(super) fn check_stored_config_version(conn: &Connection) -> Result<(), String> {
    let raw: Option<String> = conn
        .query_row("SELECT value FROM app_config WHERE id=1", [], |r| r.get(0))
        .optional()
        .map_err(|e| format!("读取已存配置版本失败：{e}"))?;
    if let Some(raw) = raw {
        config::check_config_header(&raw).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub(super) fn init_schema(conn: &Connection) -> Result<(), String> {
    if sqlite_object_exists(conn, "table", "app_config")
        .map_err(|e| format!("检查配置表失败：{e}"))?
    {
        check_stored_config_version(conn)?;
    }
    let dropped_legacy_search = drop_legacy_sized_query_log_search(conn)?;
    let query_log_search_existed = sqlite_object_exists(conn, "table", "query_logs_search")
        .map_err(|e| format!("检查查询日志搜索索引失败：{e}"))?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;

        CREATE TABLE IF NOT EXISTS app_config (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            value TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS database_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        ) WITHOUT ROWID;

        -- Web 管理密码哈希单独存表，不放进 app_config：配置导出/导入天然不携带密码，
        -- 也不会因为导入别处的配置而带进别人的密码。桌面版不建登录流程，但表结构保持
        -- 无条件创建，这样同一个数据目录在 desktop 与 web-admin 构建之间可以互换。
        CREATE TABLE IF NOT EXISTS web_admin_credential (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            password_hash TEXT NOT NULL,
            updated_at INTEGER NOT NULL
        );

        -- 安全事件此前只存在内存里，重启即丢。这里落盘保存聚合后的条目：
        -- (类型, 协议, 客户端, 原因, 首次时间) 天然唯一，增量写入累加计数并更新末次时间。
        CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            protocol TEXT NOT NULL,
            client_ip TEXT NOT NULL,
            reason TEXT NOT NULL,
            first_seen_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            count INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS query_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp INTEGER NOT NULL,
            domain TEXT NOT NULL,
            client_ip TEXT,
            blocked INTEGER NOT NULL DEFAULT 0,
            forwarded INTEGER NOT NULL DEFAULT 0,
            failed INTEGER NOT NULL DEFAULT 0,
            upstream_server TEXT,
            upstream_duration_ms INTEGER,
            processing_duration_ms REAL,
            error TEXT,
            matched_rule TEXT,
            rule_source TEXT,
            rule_type TEXT,
            important_overrode INTEGER NOT NULL DEFAULT 0,
            allowlist_rule TEXT,
            query_type INTEGER,
            query_class INTEGER,
            transport TEXT,
            response_source TEXT,
            response_code INTEGER,
            response_answer_count INTEGER,
            response_answers TEXT,
            response_truncated INTEGER
        );

        CREATE TABLE IF NOT EXISTS query_log_minute_stats (
            minute INTEGER PRIMARY KEY,
            queries INTEGER NOT NULL DEFAULT 0,
            blocked INTEGER NOT NULL DEFAULT 0,
            forwarded INTEGER NOT NULL DEFAULT 0,
            failed INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS query_log_domain_stats (
            minute INTEGER NOT NULL,
            domain TEXT NOT NULL,
            queries INTEGER NOT NULL DEFAULT 0,
            blocked INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (minute, domain)
        );

        CREATE TABLE IF NOT EXISTS query_log_upstream_stats (
            minute INTEGER NOT NULL,
            upstream_server TEXT NOT NULL,
            requests INTEGER NOT NULL DEFAULT 0,
            latency_total_ms INTEGER NOT NULL DEFAULT 0,
            latency_samples INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (minute, upstream_server)
        );

        CREATE TABLE IF NOT EXISTS query_log_client_stats (
            minute INTEGER NOT NULL,
            client_ip TEXT NOT NULL,
            queries INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (minute, client_ip)
        );

        CREATE TABLE IF NOT EXISTS query_log_blocklist_stats (
            minute INTEGER NOT NULL,
            rule_source TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (minute, rule_source)
        );

        CREATE TABLE IF NOT EXISTS dashboard_summary_stats (
            scope TEXT NOT NULL,
            dimension TEXT NOT NULL,
            value TEXT NOT NULL,
            queries INTEGER NOT NULL DEFAULT 0,
            blocked INTEGER NOT NULL DEFAULT 0,
            forwarded INTEGER NOT NULL DEFAULT 0,
            failed INTEGER NOT NULL DEFAULT 0,
            requests INTEGER NOT NULL DEFAULT 0,
            latency_total_ms INTEGER NOT NULL DEFAULT 0,
            latency_samples INTEGER NOT NULL DEFAULT 0,
            client_bytes_in INTEGER NOT NULL DEFAULT 0,
            client_bytes_out INTEGER NOT NULL DEFAULT 0,
            upstream_bytes_out INTEGER NOT NULL DEFAULT 0,
            upstream_bytes_in INTEGER NOT NULL DEFAULT 0,
            cache_saved_bytes INTEGER NOT NULL DEFAULT 0,
            cache_hits INTEGER NOT NULL DEFAULT 0,
            cache_misses INTEGER NOT NULL DEFAULT 0,
            first_seen_at INTEGER NOT NULL,
            last_seen_at INTEGER NOT NULL,
            PRIMARY KEY (scope, dimension, value)
        ) WITHOUT ROWID;

        CREATE TABLE IF NOT EXISTS statistics_hourly (
            hour INTEGER NOT NULL,
            dimension TEXT NOT NULL,
            value TEXT NOT NULL,
            queries INTEGER NOT NULL DEFAULT 0,
            blocked INTEGER NOT NULL DEFAULT 0,
            forwarded INTEGER NOT NULL DEFAULT 0,
            failed INTEGER NOT NULL DEFAULT 0,
            requests INTEGER NOT NULL DEFAULT 0,
            latency_total_ms INTEGER NOT NULL DEFAULT 0,
            latency_samples INTEGER NOT NULL DEFAULT 0,
            client_bytes_in INTEGER NOT NULL DEFAULT 0,
            client_bytes_out INTEGER NOT NULL DEFAULT 0,
            upstream_bytes_out INTEGER NOT NULL DEFAULT 0,
            upstream_bytes_in INTEGER NOT NULL DEFAULT 0,
            cache_saved_bytes INTEGER NOT NULL DEFAULT 0,
            cache_hits INTEGER NOT NULL DEFAULT 0,
            cache_misses INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour, dimension, value)
        ) WITHOUT ROWID;
        ",
    )
    .map_err(|e| format!("初始化数据库失败：{e}"))?;
    add_column_if_missing(conn, "query_logs", "upstream_server", "TEXT")?;
    add_column_if_missing(conn, "query_logs", "upstream_duration_ms", "INTEGER")?;
    add_column_if_missing(conn, "query_logs", "processing_duration_ms", "REAL")?;
    add_column_if_missing(conn, "query_logs", "matched_rule", "TEXT")?;
    add_column_if_missing(conn, "query_logs", "rule_source", "TEXT")?;
    add_column_if_missing(conn, "query_logs", "rule_type", "TEXT")?;
    add_column_if_missing(
        conn,
        "query_logs",
        "important_overrode",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    add_column_if_missing(conn, "query_logs", "allowlist_rule", "TEXT")?;
    add_column_if_missing(conn, "query_logs", "query_type", "INTEGER")?;
    add_column_if_missing(conn, "query_logs", "query_class", "INTEGER")?;
    add_column_if_missing(conn, "query_logs", "transport", "TEXT")?;
    add_column_if_missing(conn, "query_logs", "response_source", "TEXT")?;
    add_column_if_missing(conn, "query_logs", "response_code", "INTEGER")?;
    add_column_if_missing(conn, "query_logs", "response_answer_count", "INTEGER")?;
    add_column_if_missing(conn, "query_logs", "response_answers", "TEXT")?;
    add_column_if_missing(conn, "query_logs", "response_truncated", "INTEGER")?;
    // 流量与缓存命中统计是后加的，老库按 0 起算（O(1) 加列，避免启动时全表扫描旧查询日志）。
    for table in ["statistics_hourly", "dashboard_summary_stats"] {
        for column in [
            "client_bytes_in",
            "client_bytes_out",
            "upstream_bytes_out",
            "upstream_bytes_in",
            "cache_saved_bytes",
            "cache_hits",
            "cache_misses",
        ] {
            add_column_if_missing(conn, table, column, "INTEGER NOT NULL DEFAULT 0")?;
        }
    }
    conn.execute_batch(
        "
        -- columnsize = 0 省掉逐行的列长度记录：detail = none 下本就无法用 bm25 排序，
        -- 搜索只做 LIKE 匹配，这份 docsize 影子表纯属额外占用。
        CREATE VIRTUAL TABLE IF NOT EXISTS query_logs_search USING fts5(
            domain,
            client_ip,
            upstream_server,
            error,
            content = 'query_logs',
            content_rowid = 'id',
            tokenize = 'trigram',
            detail = 'none',
            columnsize = 0
        );

        CREATE TRIGGER IF NOT EXISTS query_logs_search_insert
        AFTER INSERT ON query_logs BEGIN
            INSERT INTO query_logs_search(
                rowid, domain, client_ip, upstream_server, error
            ) VALUES (
                new.id, new.domain, new.client_ip, new.upstream_server, new.error
            );
        END;
        CREATE TRIGGER IF NOT EXISTS query_logs_search_delete
        AFTER DELETE ON query_logs BEGIN
            INSERT INTO query_logs_search(
                query_logs_search, rowid, domain, client_ip, upstream_server, error
            ) VALUES (
                'delete', old.id, old.domain, old.client_ip, old.upstream_server, old.error
            );
        END;
        CREATE TRIGGER IF NOT EXISTS query_logs_search_update
        AFTER UPDATE OF domain, client_ip, upstream_server, error ON query_logs BEGIN
            INSERT INTO query_logs_search(
                query_logs_search, rowid, domain, client_ip, upstream_server, error
            ) VALUES (
                'delete', old.id, old.domain, old.client_ip, old.upstream_server, old.error
            );
            INSERT INTO query_logs_search(
                rowid, domain, client_ip, upstream_server, error
            ) VALUES (
                new.id, new.domain, new.client_ip, new.upstream_server, new.error
            );
        END;

        -- 下面三个旧索引服务于早期直接扫描 query_logs 的统计/精确筛选；当前统计走
        -- 汇总表、模糊搜索走 trigram，继续维护它们只会放大每条日志的写入与占用。
        DROP INDEX IF EXISTS idx_query_logs_domain;
        DROP INDEX IF EXISTS idx_query_logs_blocked_domain;
        DROP INDEX IF EXISTS idx_query_logs_upstream_server;

        CREATE INDEX IF NOT EXISTS idx_query_logs_timestamp
            ON query_logs(timestamp);
        CREATE INDEX IF NOT EXISTS idx_query_logs_blocked_timestamp
            ON query_logs(timestamp DESC, id DESC) WHERE blocked = 1;
        CREATE INDEX IF NOT EXISTS idx_query_logs_failed_timestamp
            ON query_logs(timestamp DESC, id DESC) WHERE failed = 1;
        CREATE INDEX IF NOT EXISTS idx_query_logs_processed_timestamp
            ON query_logs(timestamp DESC, id DESC) WHERE blocked = 0 AND failed = 0;
        CREATE INDEX IF NOT EXISTS idx_query_log_domain_stats_domain
            ON query_log_domain_stats(domain);
        CREATE INDEX IF NOT EXISTS idx_query_log_upstream_stats_upstream
            ON query_log_upstream_stats(upstream_server);
        CREATE INDEX IF NOT EXISTS idx_query_log_client_stats_client
            ON query_log_client_stats(client_ip);
        CREATE INDEX IF NOT EXISTS idx_query_log_blocklist_stats_source
            ON query_log_blocklist_stats(rule_source);
        -- 永久排行榜只读取非零数据。升级时移除旧的全量索引，改用新名称的部分索引；
        -- 后续启动因 IF NOT EXISTS 不会重复重建。
        DROP INDEX IF EXISTS idx_dashboard_summary_queries;
        DROP INDEX IF EXISTS idx_dashboard_summary_blocked;
        DROP INDEX IF EXISTS idx_dashboard_summary_requests;
        CREATE INDEX IF NOT EXISTS idx_dashboard_summary_queries_nonzero
            ON dashboard_summary_stats(scope, dimension, queries DESC, value)
            WHERE queries > 0;
        CREATE INDEX IF NOT EXISTS idx_dashboard_summary_blocked_nonzero
            ON dashboard_summary_stats(scope, dimension, blocked DESC, value)
            WHERE blocked > 0;
        CREATE INDEX IF NOT EXISTS idx_dashboard_summary_requests_nonzero
            ON dashboard_summary_stats(scope, dimension, requests DESC, value)
            WHERE requests > 0;
        CREATE INDEX IF NOT EXISTS idx_statistics_hourly_dimension_window
            ON statistics_hourly(dimension, hour, value);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_security_events_identity
            ON security_events(event_type, protocol, client_ip, reason, first_seen_at);
        CREATE INDEX IF NOT EXISTS idx_security_events_last_seen
            ON security_events(last_seen_at DESC, id DESC);
        ",
    )
    .map_err(|e| format!("初始化数据库索引失败：{e}"))?;
    let hourly_statistics_initialized = database_meta_key_exists(
        conn,
        HOURLY_STATISTICS_INITIALIZED_KEY,
        "检查小时统计迁移状态",
    )?;
    if !hourly_statistics_initialized
        && !table_has_rows(conn, "dashboard_summary_stats")
            .map_err(|e| format!("检查仪表盘汇总数据失败：{e}"))?
    {
        backfill_query_log_stats_if_empty(conn)?;
        backfill_dashboard_summary_if_empty(conn)?;
    }
    initialize_hourly_statistics(conn)?;
    initialize_lifetime_statistics(conn)?;
    initialize_client_blocked_statistics(conn)?;
    migrate_blocklist_source_to_id(conn)?;
    initialize_query_log_search(conn, query_log_search_existed)?;
    if dropped_legacy_search {
        mark_pending_compaction(conn)?;
    }
    Ok(())
}

/// 把统计与查询日志里按清单名记录的来源改写成清单 ID 标记。
///
/// v0.2.7 之前来源存的是清单名，改名等于换了统计对象，历史会断成两段。改用 ID 之后
/// 需要把存量数据接上：按当前配置的「名称 → ID」对应关系回填一次。
///
/// 升级前就改过名、库里留下的旧名匹配不到任何清单，只能原样留着——它已经无从判断
/// 属于哪个清单了；这类记录不在排行里显示，也不影响其它数据。
pub(super) fn migrate_blocklist_source_to_id(conn: &Connection) -> Result<(), String> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("创建清单来源迁移事务失败：{e}"))?;
    if database_meta_key_exists(&tx, BLOCKLIST_SOURCE_ID_KEY, "检查清单来源迁移状态")? {
        return Ok(());
    }

    let raw: Option<String> = tx
        .query_row("SELECT value FROM app_config WHERE id = 1", [], |row| {
            row.get(0)
        })
        .optional()
        .map_err(|e| format!("读取配置以迁移清单来源失败：{e}"))?;

    if let Some(raw) = raw {
        let config: AppConfig =
            serde_json::from_str(&raw).map_err(|e| format!("解析配置以迁移清单来源失败：{e}"))?;
        for filter in &config.filters {
            let tag = config::filter_source_tag(filter.id.trim());
            if filter.name.is_empty() || filter.name == tag {
                continue;
            }
            // 统计表以 value 为主键的一部分，理论上不会撞车，但按合并写更稳妥。
            tx.execute(
                "INSERT INTO statistics_hourly (
                     hour, dimension, value, queries, blocked, forwarded, failed,
                     requests, latency_total_ms, latency_samples,
                        client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses
                 )
                 SELECT hour, dimension, ?2, queries, blocked, forwarded, failed,
                        requests, latency_total_ms, latency_samples,
                        client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses
                 FROM statistics_hourly
                 WHERE dimension = 'blocklist' AND value = ?1
                 ON CONFLICT(hour, dimension, value) DO UPDATE SET
                     queries = queries + excluded.queries,
                     blocked = blocked + excluded.blocked,
                     forwarded = forwarded + excluded.forwarded,
                     failed = failed + excluded.failed,
                     requests = requests + excluded.requests,
                     latency_total_ms = latency_total_ms + excluded.latency_total_ms,
                     client_bytes_in = client_bytes_in + excluded.client_bytes_in,
                     client_bytes_out = client_bytes_out + excluded.client_bytes_out,
                     upstream_bytes_out = upstream_bytes_out + excluded.upstream_bytes_out,
                     upstream_bytes_in = upstream_bytes_in + excluded.upstream_bytes_in,
                     cache_saved_bytes = cache_saved_bytes + excluded.cache_saved_bytes,
                     cache_hits = cache_hits + excluded.cache_hits,
                     cache_misses = cache_misses + excluded.cache_misses,
                     latency_samples = latency_samples + excluded.latency_samples",
                params![filter.name, tag],
            )
            .map_err(|e| format!("迁移清单小时统计失败：{e}"))?;
            tx.execute(
                "DELETE FROM statistics_hourly WHERE dimension = 'blocklist' AND value = ?1",
                params![filter.name],
            )
            .map_err(|e| format!("清理清单旧名小时统计失败：{e}"))?;
            tx.execute(
                "INSERT INTO dashboard_summary_stats (
                     scope, dimension, value, queries, blocked, forwarded, failed,
                     requests, latency_total_ms, latency_samples,
                        client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses, first_seen_at, last_seen_at
                 )
                 SELECT scope, dimension, ?2, queries, blocked, forwarded, failed,
                        requests, latency_total_ms, latency_samples,
                        client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses, first_seen_at, last_seen_at
                 FROM dashboard_summary_stats
                 WHERE dimension = 'blocklist' AND value = ?1
                 ON CONFLICT(scope, dimension, value) DO UPDATE SET
                     queries = queries + excluded.queries,
                     blocked = blocked + excluded.blocked,
                     forwarded = forwarded + excluded.forwarded,
                     failed = failed + excluded.failed,
                     requests = requests + excluded.requests,
                     latency_total_ms = latency_total_ms + excluded.latency_total_ms,
                     client_bytes_in = client_bytes_in + excluded.client_bytes_in,
                     client_bytes_out = client_bytes_out + excluded.client_bytes_out,
                     upstream_bytes_out = upstream_bytes_out + excluded.upstream_bytes_out,
                     upstream_bytes_in = upstream_bytes_in + excluded.upstream_bytes_in,
                     cache_saved_bytes = cache_saved_bytes + excluded.cache_saved_bytes,
                     cache_hits = cache_hits + excluded.cache_hits,
                     cache_misses = cache_misses + excluded.cache_misses,
                     latency_samples = latency_samples + excluded.latency_samples,
                     first_seen_at = min(first_seen_at, excluded.first_seen_at),
                     last_seen_at = max(last_seen_at, excluded.last_seen_at)",
                params![filter.name, tag],
            )
            .map_err(|e| format!("迁移清单累计统计失败：{e}"))?;
            tx.execute(
                "DELETE FROM dashboard_summary_stats WHERE dimension = 'blocklist' AND value = ?1",
                params![filter.name],
            )
            .map_err(|e| format!("清理清单旧名累计统计失败：{e}"))?;
            tx.execute(
                "UPDATE query_logs SET rule_source = ?2 WHERE rule_source = ?1",
                params![filter.name, tag],
            )
            .map_err(|e| format!("迁移查询日志清单来源失败：{e}"))?;
        }
    }

    tx.execute(
        "INSERT OR REPLACE INTO database_meta (key, value) VALUES (?1, '1')",
        params![BLOCKLIST_SOURCE_ID_KEY],
    )
    .map_err(|e| format!("保存清单来源迁移状态失败：{e}"))?;
    tx.commit()
        .map_err(|e| format!("提交清单来源迁移失败：{e}"))
}

fn initialize_hourly_statistics(conn: &Connection) -> Result<(), String> {
    let initialized = database_meta_key_exists(
        conn,
        HOURLY_STATISTICS_INITIALIZED_KEY,
        "检查小时统计迁移状态",
    )?;
    if initialized {
        return Ok(());
    }

    backfill_hourly_statistics_if_empty(conn)?;
    mark_hourly_statistics_initialized(conn)
}

pub(super) fn mark_hourly_statistics_initialized(conn: &Connection) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO database_meta (key, value) VALUES (?1, '1')",
        params![HOURLY_STATISTICS_INITIALIZED_KEY],
    )
    .map_err(|e| format!("保存小时统计迁移状态失败：{e}"))?;
    Ok(())
}

pub(super) fn initialize_lifetime_statistics(conn: &Connection) -> Result<(), String> {
    let initialized = database_meta_key_exists(
        conn,
        LIFETIME_STATISTICS_INITIALIZED_KEY,
        "检查永久统计迁移状态",
    )?;
    if initialized {
        return Ok(());
    }

    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("创建永久统计迁移事务失败：{e}"))?;
    rebuild_lifetime_statistics(&tx, None)?;
    tx.execute(
        "INSERT OR REPLACE INTO database_meta (key, value) VALUES (?1, '1')",
        params![LIFETIME_STATISTICS_INITIALIZED_KEY],
    )
    .map_err(|e| format!("保存永久统计迁移状态失败：{e}"))?;
    tx.commit()
        .map_err(|e| format!("提交永久统计迁移失败：{e}"))
}

fn initialize_client_blocked_statistics(conn: &Connection) -> Result<(), String> {
    if database_meta_key_exists(
        conn,
        CLIENT_BLOCKED_STATISTICS_INITIALIZED_KEY,
        "检查客户端拦截统计迁移状态",
    )? {
        return Ok(());
    }
    conn.execute_batch(
        "CREATE TEMP TABLE client_blocked_backfill AS
             SELECT timestamp / 3600 AS hour, client_ip AS value, COUNT(*) AS blocked
             FROM query_logs
             WHERE blocked = 1 AND client_ip IS NOT NULL AND client_ip <> ''
             GROUP BY timestamp / 3600, client_ip;
         CREATE UNIQUE INDEX client_blocked_backfill_key
             ON client_blocked_backfill(hour, value);
         UPDATE statistics_hourly
         SET blocked = COALESCE((
             SELECT backfill.blocked
             FROM client_blocked_backfill AS backfill
             WHERE backfill.hour = statistics_hourly.hour
               AND backfill.value = statistics_hourly.value
         ), 0)
         WHERE dimension = 'client';
         UPDATE dashboard_summary_stats
         SET blocked = COALESCE((
             SELECT SUM(hourly.blocked)
             FROM statistics_hourly AS hourly
             WHERE hourly.dimension = 'client'
               AND hourly.value = dashboard_summary_stats.value
         ), 0)
         WHERE scope = 'all' AND dimension = 'client';
         DROP TABLE client_blocked_backfill;",
    )
    .map_err(|error| format!("回填客户端拦截统计失败：{error}"))?;
    conn.execute(
        "INSERT OR REPLACE INTO database_meta (key, value) VALUES (?1, '1')",
        params![CLIENT_BLOCKED_STATISTICS_INITIALIZED_KEY],
    )
    .map_err(|error| format!("保存客户端拦截统计迁移状态失败：{error}"))?;
    Ok(())
}

pub(super) fn rebuild_lifetime_statistics(
    conn: &Connection,
    since_hour: Option<i64>,
) -> Result<(), String> {
    conn.execute(
        "DELETE FROM dashboard_summary_stats WHERE scope = 'all'",
        [],
    )
    .map_err(|e| format!("重置旧永久统计失败：{e}"))?;
    let where_sql = if since_hour.is_some() {
        "WHERE hour >= ?1"
    } else {
        ""
    };
    let sql = format!(
        "INSERT INTO dashboard_summary_stats (
            scope, dimension, value, queries, blocked, forwarded, failed,
            requests, latency_total_ms, latency_samples, client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses, first_seen_at, last_seen_at
         )
         SELECT
            'all', dimension, value, SUM(queries), SUM(blocked), SUM(forwarded),
            SUM(failed), SUM(requests), SUM(latency_total_ms), SUM(latency_samples),
            SUM(client_bytes_in), SUM(client_bytes_out), SUM(upstream_bytes_out), SUM(upstream_bytes_in), SUM(cache_saved_bytes), SUM(cache_hits), SUM(cache_misses),
            MIN(hour) * 3600, MAX(hour) * 3600
         FROM statistics_hourly
         {where_sql}
         GROUP BY dimension, value"
    );
    match since_hour {
        Some(since_hour) => conn.execute(&sql, params![since_hour]),
        None => conn.execute(&sql, []),
    }
    .map_err(|e| format!("汇总永久统计失败：{e}"))?;
    Ok(())
}

/// 旧版本的搜索索引带 columnsize = 1，会为每条日志额外维护一份列长度记录。
/// FTS5 的建表选项无法原地修改，只能删表；随后 init_schema 会按新选项重建结构，
/// 内容由 initialize_query_log_search 检测到表不存在时 rebuild 补齐。
fn drop_legacy_sized_query_log_search(conn: &Connection) -> Result<bool, String> {
    let has_docsize = sqlite_object_exists(conn, "table", "query_logs_search_docsize")
        .map_err(|e| format!("检查查询日志搜索索引结构失败：{e}"))?;
    if !has_docsize {
        return Ok(false);
    }
    conn.execute_batch("DROP TABLE IF EXISTS query_logs_search")
        .map_err(|e| format!("清理旧版查询日志搜索索引失败：{e}"))?;
    Ok(true)
}

/// 打上待压缩标记。调用点须保证 database_meta 已建好。
fn mark_pending_compaction(conn: &Connection) -> Result<(), String> {
    conn.execute(
        "INSERT OR REPLACE INTO database_meta (key, value) VALUES (?1, '1')",
        params![PENDING_COMPACTION_KEY],
    )
    .map(|_| ())
    .map_err(|e| format!("标记待压缩状态失败：{e}"))
}

pub(super) fn optimize_query_log_search(conn: &Connection) -> Result<(), String> {
    conn.execute(
        "INSERT INTO query_logs_search(query_logs_search) VALUES('optimize')",
        [],
    )
    .map(|_| ())
    .map_err(|e| format!("压缩查询日志搜索索引失败：{e}"))
}

fn initialize_query_log_search(
    conn: &Connection,
    search_table_existed: bool,
) -> Result<(), String> {
    let initialized = database_meta_key_exists(
        conn,
        QUERY_LOG_SEARCH_INITIALIZED_KEY,
        "检查查询日志搜索迁移状态",
    )?;
    if initialized && search_table_existed {
        return Ok(());
    }

    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("创建查询日志搜索迁移事务失败：{e}"))?;
    tx.execute(
        "INSERT INTO query_logs_search(query_logs_search) VALUES('rebuild')",
        [],
    )
    .map_err(|e| format!("构建查询日志搜索索引失败：{e}"))?;
    tx.execute(
        "INSERT OR REPLACE INTO database_meta (key, value) VALUES (?1, '1')",
        params![QUERY_LOG_SEARCH_INITIALIZED_KEY],
    )
    .map_err(|e| format!("保存查询日志搜索迁移状态失败：{e}"))?;
    tx.commit()
        .map_err(|e| format!("提交查询日志搜索迁移失败：{e}"))
}

pub(super) fn configure_connection(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA temp_store = MEMORY;
        PRAGMA cache_size = -8192;
        PRAGMA wal_autocheckpoint = 1000;
        ",
    )
    .map_err(|e| format!("配置数据库连接失败：{e}"))?;
    conn.pragma_update(
        None,
        "journal_size_limit",
        WAL_JOURNAL_SIZE_LIMIT_BYTES as i64,
    )
    .map_err(|e| format!("配置 WAL 文件大小限制失败：{e}"))?;
    Ok(())
}

fn backfill_query_log_stats_if_empty(conn: &Connection) -> Result<(), String> {
    if !table_has_rows(conn, "query_logs").map_err(|e| format!("检查查询日志回填数据失败：{e}"))?
    {
        return Ok(());
    }

    backfill_stats_table_if_empty(
        conn,
        "query_log_minute_stats",
        "
        INSERT INTO query_log_minute_stats (minute, queries, blocked, forwarded, failed)
        SELECT
            timestamp / 60,
            COUNT(*),
            COALESCE(SUM(blocked), 0),
            COALESCE(SUM(forwarded), 0),
            COALESCE(SUM(failed), 0)
        FROM query_logs
        GROUP BY timestamp / 60;
        ",
    )?;
    backfill_stats_table_if_empty(
        conn,
        "query_log_domain_stats",
        "
        INSERT INTO query_log_domain_stats (minute, domain, queries, blocked)
        SELECT
            timestamp / 60,
            domain,
            COUNT(*),
            COALESCE(SUM(blocked), 0)
        FROM query_logs
        GROUP BY timestamp / 60, domain;
        ",
    )?;
    backfill_stats_table_if_empty(
        conn,
        "query_log_upstream_stats",
        "
        INSERT INTO query_log_upstream_stats (
            minute,
            upstream_server,
            requests,
            latency_total_ms,
            latency_samples
        )
        SELECT
            timestamp / 60,
            upstream_server,
            COUNT(*),
            COALESCE(SUM(COALESCE(upstream_duration_ms, 0)), 0),
            COUNT(upstream_duration_ms)
        FROM query_logs
        WHERE forwarded = 1 AND upstream_server IS NOT NULL
        GROUP BY timestamp / 60, upstream_server;
        ",
    )?;
    backfill_stats_table_if_empty(
        conn,
        "query_log_client_stats",
        "
        INSERT INTO query_log_client_stats (minute, client_ip, queries)
        SELECT timestamp / 60, client_ip, COUNT(*)
        FROM query_logs
        WHERE client_ip IS NOT NULL AND client_ip != ''
        GROUP BY timestamp / 60, client_ip;
        ",
    )?;
    backfill_stats_table_if_empty(
        conn,
        "query_log_blocklist_stats",
        "
        INSERT INTO query_log_blocklist_stats (minute, rule_source, hits)
        SELECT
            timestamp / 60,
            COALESCE(NULLIF(rule_source, ''), '未知来源'),
            COUNT(*)
        FROM query_logs
        WHERE blocked = 1
        GROUP BY timestamp / 60, COALESCE(NULLIF(rule_source, ''), '未知来源');
        ",
    )?;
    Ok(())
}

fn backfill_dashboard_summary_if_empty(conn: &Connection) -> Result<(), String> {
    if table_has_rows(conn, "dashboard_summary_stats")
        .map_err(|e| format!("检查仪表盘汇总数据失败：{e}"))?
    {
        return Ok(());
    }
    if !table_has_rows(conn, "query_log_minute_stats")
        .map_err(|e| format!("检查旧统计数据失败：{e}"))?
    {
        return Ok(());
    }

    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("创建仪表盘汇总回填事务失败：{e}"))?;
    tx.execute_batch(
        "
        INSERT INTO dashboard_summary_stats (
            scope, dimension, value, queries, blocked, forwarded, failed,
            first_seen_at, last_seen_at
        )
        SELECT
            strftime('%Y-%m-%d', minute * 60, 'unixepoch', 'localtime'),
            'total',
            '',
            SUM(queries),
            SUM(blocked),
            SUM(forwarded),
            SUM(failed),
            MIN(minute) * 60,
            MAX(minute) * 60
        FROM query_log_minute_stats
        GROUP BY strftime('%Y-%m-%d', minute * 60, 'unixepoch', 'localtime');

        INSERT INTO dashboard_summary_stats (
            scope, dimension, value, queries, blocked, forwarded, failed,
            first_seen_at, last_seen_at
        )
        SELECT
            'all', 'total', '', SUM(queries), SUM(blocked), SUM(forwarded), SUM(failed),
            MIN(minute) * 60, MAX(minute) * 60
        FROM query_log_minute_stats;

        INSERT INTO dashboard_summary_stats (
            scope, dimension, value, queries, blocked, first_seen_at, last_seen_at
        )
        SELECT
            'all', 'domain', domain, SUM(queries), SUM(blocked),
            MIN(minute) * 60, MAX(minute) * 60
        FROM query_log_domain_stats
        GROUP BY domain;

        INSERT INTO dashboard_summary_stats (
            scope, dimension, value, queries, first_seen_at, last_seen_at
        )
        SELECT
            'all', 'client', client_ip, SUM(queries),
            MIN(minute) * 60, MAX(minute) * 60
        FROM query_log_client_stats
        GROUP BY client_ip;

        INSERT INTO dashboard_summary_stats (
            scope, dimension, value, blocked, first_seen_at, last_seen_at
        )
        SELECT
            'all', 'blocklist', rule_source, SUM(hits),
            MIN(minute) * 60, MAX(minute) * 60
        FROM query_log_blocklist_stats
        GROUP BY rule_source;

        INSERT INTO dashboard_summary_stats (
            scope, dimension, value, requests, latency_total_ms, latency_samples,
            first_seen_at, last_seen_at
        )
        SELECT
            'all', 'upstream', upstream_server, SUM(requests),
            SUM(latency_total_ms), SUM(latency_samples),
            MIN(minute) * 60, MAX(minute) * 60
        FROM query_log_upstream_stats
        GROUP BY upstream_server;
        ",
    )
    .map_err(|e| format!("回填仪表盘汇总数据失败：{e}"))?;
    tx.commit()
        .map_err(|e| format!("提交仪表盘汇总回填失败：{e}"))
}

pub(super) fn backfill_hourly_statistics_if_empty(conn: &Connection) -> Result<(), String> {
    if table_has_rows(conn, "statistics_hourly")
        .map_err(|e| format!("检查小时统计数据失败：{e}"))?
    {
        return Ok(());
    }

    let tx = conn
        .unchecked_transaction()
        .map_err(|e| format!("创建小时统计迁移事务失败：{e}"))?;
    if table_has_rows(&tx, "dashboard_summary_stats")
        .map_err(|e| format!("检查旧仪表盘统计失败：{e}"))?
    {
        // 仪表盘汇总覆盖的历史通常比查询日志/分钟统计更长，优先迁移它，
        // 才能在“永久”模式下保留升级前的累计总数和排行。
        tx.execute_batch(
            "
            INSERT INTO statistics_hourly
                (hour, dimension, value, queries, blocked, forwarded, failed,
                 client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses)
            SELECT first_seen_at / 3600, 'total', '', queries, blocked,
                   forwarded, failed, client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses
            FROM dashboard_summary_stats
            WHERE dimension = 'total' AND value = '' AND (
                scope != 'all' OR NOT EXISTS (
                    SELECT 1 FROM dashboard_summary_stats
                    WHERE dimension = 'total' AND value = '' AND scope != 'all'
                )
            );

            INSERT INTO statistics_hourly
                (hour, dimension, value, queries, blocked, forwarded, failed,
                 requests, latency_total_ms, latency_samples,
                 client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses)
            SELECT
                last_seen_at / 3600, dimension, value, queries, blocked, forwarded,
                failed, requests, latency_total_ms, latency_samples,
                client_bytes_in, client_bytes_out, upstream_bytes_out, upstream_bytes_in, cache_saved_bytes, cache_hits, cache_misses
            FROM dashboard_summary_stats
            WHERE scope = 'all' AND dimension != 'total';
            ",
        )
        .map_err(|e| format!("迁移旧仪表盘统计失败：{e}"))?;
    } else if table_has_rows(&tx, "query_log_minute_stats")
        .map_err(|e| format!("检查旧分钟统计失败：{e}"))?
    {
        tx.execute_batch(
            "
            INSERT INTO statistics_hourly
                (hour, dimension, value, queries, blocked, forwarded, failed)
            SELECT minute / 60, 'total', '', SUM(queries), SUM(blocked),
                   SUM(forwarded), SUM(failed)
            FROM query_log_minute_stats
            GROUP BY minute / 60;

            INSERT INTO statistics_hourly
                (hour, dimension, value, queries, blocked)
            SELECT minute / 60, 'domain', domain, SUM(queries), SUM(blocked)
            FROM query_log_domain_stats
            GROUP BY minute / 60, domain;

            INSERT INTO statistics_hourly
                (hour, dimension, value, queries)
            SELECT minute / 60, 'client', client_ip, SUM(queries)
            FROM query_log_client_stats
            GROUP BY minute / 60, client_ip;

            INSERT INTO statistics_hourly
                (hour, dimension, value, blocked)
            SELECT minute / 60, 'blocklist', rule_source, SUM(hits)
            FROM query_log_blocklist_stats
            GROUP BY minute / 60, rule_source;

            INSERT INTO statistics_hourly
                (hour, dimension, value, requests, latency_total_ms, latency_samples)
            SELECT minute / 60, 'upstream', upstream_server, SUM(requests),
                   SUM(latency_total_ms), SUM(latency_samples)
            FROM query_log_upstream_stats
            GROUP BY minute / 60, upstream_server;
            ",
        )
        .map_err(|e| format!("迁移旧分钟统计失败：{e}"))?;
    }
    tx.commit()
        .map_err(|e| format!("提交小时统计迁移失败：{e}"))
}

fn backfill_stats_table_if_empty(
    conn: &Connection,
    table: &str,
    backfill_sql: &str,
) -> Result<(), String> {
    if table_has_rows(conn, table).map_err(|e| format!("检查 {table} 统计失败：{e}"))? {
        return Ok(());
    }
    conn.execute_batch(backfill_sql)
        .map_err(|e| format!("回填 {table} 统计失败：{e}"))
}

fn table_has_rows(conn: &Connection, table: &str) -> rusqlite::Result<bool> {
    conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM {table} LIMIT 1)"),
        [],
        |row| row.get(0),
    )
}

pub(super) fn database_meta_key_exists(
    conn: &Connection,
    key: &str,
    label: &str,
) -> Result<bool, String> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM database_meta WHERE key = ?1)",
        params![key],
        |row| row.get(0),
    )
    .map_err(|e| format!("{label}失败：{e}"))
}

pub(super) fn sqlite_object_exists(
    conn: &Connection,
    object_type: &str,
    name: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(
            SELECT 1 FROM sqlite_master WHERE type = ?1 AND name = ?2
         )",
        params![object_type, name],
        |row| row.get(0),
    )
}

fn add_column_if_missing(
    conn: &Connection,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<(), String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({table})"))
        .map_err(|e| format!("读取数据库表结构失败：{e}"))?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| format!("读取数据库字段失败：{e}"))?;

    for current in columns {
        if current.map_err(|e| format!("解析数据库字段失败：{e}"))? == column {
            return Ok(());
        }
    }

    conn.execute(
        &format!("ALTER TABLE {table} ADD COLUMN {column} {definition}"),
        [],
    )
    .map_err(|e| format!("迁移数据库字段失败：{e}"))?;
    Ok(())
}
