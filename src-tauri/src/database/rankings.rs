use std::collections::HashMap;

use rusqlite::{Connection, params};

use crate::dns::{TrafficBucket, UpstreamLatencyStat, UpstreamRequestStat};

use super::{
    ClientStatsResult, DomainStatsResult, TRAFFIC_RETENTION_HOURS, read_u64, u64_to_db_i64,
    unix_now,
};

type ClientRankings = (HashMap<String, u64>, HashMap<String, u64>);
type DomainCountRankings = (HashMap<String, u64>, HashMap<String, u64>);

pub(super) fn grouped_domain_stats(
    conn: &Connection,
    since_hour: u64,
) -> Result<DomainStatsResult, String> {
    if since_hour == 0 {
        let (query_counts, blocked_counts) = grouped_lifetime_domain_counts(conn)?;
        let traffic_counts = lifetime_traffic_rank(conn, "domain", "域名流量排行")?;
        return Ok((query_counts, blocked_counts, traffic_counts));
    }
    let since = u64_to_db_i64(since_hour, "域名统计起始小时")?;
    // domain 维度占 statistics_hourly 95% 以上行，用 `+dimension = 'domain'` 让 SQLite
    // 沿 WITHOUT ROWID 聚簇主键 (hour, dimension, value) 顺序扫描，免去数十万次二级索引回表，
    // 并把查询、拦截与流量三份排行合并到同一份物化聚合中一次完成。
    let mut stmt = conn
        .prepare(
            "WITH aggregated AS MATERIALIZED (
                 SELECT
                     value,
                     SUM(queries) AS queries,
                     SUM(blocked) AS blocked,
                     SUM(
                         client_bytes_in
                         + client_bytes_out
                         + upstream_bytes_out
                         + upstream_bytes_in
                     ) AS bytes
                 FROM statistics_hourly
                 WHERE hour >= ?1 AND +dimension = 'domain'
                 GROUP BY value
             ),
             query_rank AS (
                 SELECT 0 AS ranking, value, queries AS count
                 FROM aggregated
                 WHERE queries > 0
                 ORDER BY queries DESC, value ASC
                 LIMIT 200
             ),
             blocked_rank AS (
                 SELECT 1 AS ranking, value, blocked AS count
                 FROM aggregated
                 WHERE blocked > 0
                 ORDER BY blocked DESC, value ASC
                 LIMIT 200
             ),
             traffic_rank AS (
                 SELECT 2 AS ranking, value, bytes AS count
                 FROM aggregated
                 WHERE bytes > 0
                 ORDER BY bytes DESC, value ASC
                 LIMIT 200
             )
             SELECT * FROM query_rank
             UNION ALL
             SELECT * FROM blocked_rank
             UNION ALL
             SELECT * FROM traffic_rank",
        )
        .map_err(|e| format!("准备域名排行查询失败：{e}"))?;
    let rows = stmt
        .query_map(params![since], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                read_u64(row, 2)?,
            ))
        })
        .map_err(|e| format!("读取域名排行失败：{e}"))?;

    let mut query_counts = HashMap::new();
    let mut blocked_counts = HashMap::new();
    let mut traffic_counts = HashMap::new();
    for row in rows {
        let (ranking, domain, count) = row.map_err(|e| format!("解析域名排行失败：{e}"))?;
        match ranking {
            0 => {
                query_counts.insert(domain, count);
            }
            1 => {
                blocked_counts.insert(domain, count);
            }
            2 => {
                if !domain.is_empty() {
                    traffic_counts.insert(domain, count);
                }
            }
            _ => return Err("域名排行类型无效".into()),
        }
    }
    Ok((query_counts, blocked_counts, traffic_counts))
}

fn grouped_lifetime_domain_counts(conn: &Connection) -> Result<DomainCountRankings, String> {
    let mut stmt = conn
        .prepare(
            "SELECT 0 AS ranking, value, queries AS count
             FROM (
                 SELECT value, queries
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'domain' AND queries > 0
                 ORDER BY queries DESC, value ASC
                 LIMIT 200
             )
             UNION ALL
             SELECT 1 AS ranking, value, blocked AS count
             FROM (
                 SELECT value, blocked
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'domain' AND blocked > 0
                 ORDER BY blocked DESC, value ASC
                 LIMIT 200
             )",
        )
        .map_err(|e| format!("准备永久域名排行查询失败：{e}"))?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                read_u64(row, 2)?,
            ))
        })
        .map_err(|e| format!("读取永久域名排行失败：{e}"))?;

    let mut query_counts = HashMap::new();
    let mut blocked_counts = HashMap::new();
    for row in rows {
        let (ranking, domain, count) = row.map_err(|e| format!("解析永久域名排行失败：{e}"))?;
        match ranking {
            0 => {
                query_counts.insert(domain, count);
            }
            1 => {
                blocked_counts.insert(domain, count);
            }
            _ => return Err("永久域名排行类型无效".into()),
        }
    }
    Ok((query_counts, blocked_counts))
}

pub(super) fn grouped_client_stats(
    conn: &Connection,
    since_hour: u64,
) -> Result<ClientStatsResult, String> {
    if since_hour == 0 {
        let mut stmt = conn
            .prepare(
                "SELECT value, queries, blocked
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'client' AND queries > 0
                 ORDER BY queries DESC, value ASC
                 LIMIT 200",
            )
            .map_err(|e| format!("准备永久客户端排行查询失败：{e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    read_u64(row, 1)?,
                    read_u64(row, 2)?,
                ))
            })
            .map_err(|e| format!("读取永久客户端排行失败：{e}"))?;
        let (requests, blocked) = collect_client_counts(rows, "永久客户端排行")?;
        let traffic = lifetime_traffic_rank(conn, "client", "客户端流量排行")?;
        return Ok((requests, blocked, traffic));
    }
    let since = u64_to_db_i64(since_hour, "客户端统计起始小时")?;
    let mut stmt = conn
        .prepare(
            "WITH aggregated AS MATERIALIZED (
                 SELECT
                     value,
                     SUM(queries) AS queries,
                     SUM(blocked) AS blocked,
                     SUM(
                         client_bytes_in
                         + client_bytes_out
                         + upstream_bytes_out
                         + upstream_bytes_in
                     ) AS bytes
                 FROM statistics_hourly
                 WHERE dimension = 'client' AND hour >= ?1
                 GROUP BY value
             ),
             count_rank AS (
                 SELECT 0 AS ranking, value, queries, blocked
                 FROM aggregated
                 WHERE queries > 0
                 ORDER BY queries DESC, value ASC
                 LIMIT 200
             ),
             traffic_rank AS (
                 SELECT 1 AS ranking, value, bytes AS queries, 0 AS blocked
                 FROM aggregated
                 WHERE bytes > 0
                 ORDER BY bytes DESC, value ASC
                 LIMIT 200
             )
             SELECT * FROM count_rank
             UNION ALL
             SELECT * FROM traffic_rank",
        )
        .map_err(|e| format!("准备客户端排行查询失败：{e}"))?;
    let rows = stmt
        .query_map(params![since], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                read_u64(row, 2)?,
                read_u64(row, 3)?,
            ))
        })
        .map_err(|e| format!("读取客户端排行失败：{e}"))?;

    let mut requests = HashMap::new();
    let mut blocked = HashMap::new();
    let mut traffic = HashMap::new();
    for row in rows {
        let (ranking, client, first_val, second_val) =
            row.map_err(|e| format!("解析客户端排行失败：{e}"))?;
        match ranking {
            0 => {
                requests.insert(client.clone(), first_val);
                if second_val > 0 {
                    blocked.insert(client, second_val);
                }
            }
            1 => {
                if !client.is_empty() {
                    traffic.insert(client, first_val);
                }
            }
            _ => return Err("客户端排行类型无效".into()),
        }
    }
    Ok((requests, blocked, traffic))
}

fn collect_client_counts<T>(rows: T, label: &str) -> Result<ClientRankings, String>
where
    T: IntoIterator<Item = rusqlite::Result<(String, u64, u64)>>,
{
    let mut requests = HashMap::new();
    let mut blocked = HashMap::new();
    for row in rows {
        let (client, query_count, blocked_count) =
            row.map_err(|e| format!("解析{label}失败：{e}"))?;
        requests.insert(client.clone(), query_count);
        if blocked_count > 0 {
            blocked.insert(client, blocked_count);
        }
    }
    Ok((requests, blocked))
}

pub(super) fn blocklist_hit_counts(
    conn: &Connection,
    since_hour: u64,
) -> Result<HashMap<String, u64>, String> {
    if since_hour == 0 {
        return lifetime_count_ranking(conn, "blocklist", "blocked", "黑名单");
    }
    let since = u64_to_db_i64(since_hour, "黑名单统计起始小时")?;
    let mut stmt = conn
        .prepare(
            "SELECT value, SUM(blocked) AS blocked
             FROM statistics_hourly
             WHERE dimension = 'blocklist' AND hour >= ?1
             GROUP BY value
             HAVING SUM(blocked) > 0
             ORDER BY SUM(blocked) DESC, value ASC
             LIMIT 200",
        )
        .map_err(|e| format!("准备黑名单排行查询失败：{e}"))?;
    let rows = stmt
        .query_map(params![since], |row| {
            Ok((row.get::<_, String>(0)?, read_u64(row, 1)?))
        })
        .map_err(|e| format!("读取黑名单排行失败：{e}"))?;

    let mut counts = HashMap::new();
    for row in rows {
        let (source, count) = row.map_err(|e| format!("解析黑名单排行失败：{e}"))?;
        counts.insert(source, count);
    }
    Ok(counts)
}

fn lifetime_count_ranking(
    conn: &Connection,
    dimension: &str,
    count_column: &str,
    label: &str,
) -> Result<HashMap<String, u64>, String> {
    let sql = format!(
        "SELECT value, {count_column}
         FROM dashboard_summary_stats
         WHERE scope = 'all' AND dimension = ?1 AND {count_column} > 0
         ORDER BY {count_column} DESC, value ASC
         LIMIT 200"
    );
    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备永久{label}排行查询失败：{e}"))?;
    let rows = stmt
        .query_map(params![dimension], |row| {
            Ok((row.get::<_, String>(0)?, read_u64(row, 1)?))
        })
        .map_err(|e| format!("读取永久{label}排行失败：{e}"))?;
    let mut counts = HashMap::new();
    for row in rows {
        let (value, count) = row.map_err(|e| format!("解析永久{label}排行失败：{e}"))?;
        counts.insert(value, count);
    }
    Ok(counts)
}

pub(super) fn traffic_buckets(conn: &Connection) -> Result<Vec<TrafficBucket>, String> {
    let since_hour = unix_now().saturating_sub(TRAFFIC_RETENTION_HOURS * 3600) / 3600;
    let since = u64_to_db_i64(since_hour, "趋势统计起始小时")?;
    let mut stmt = conn
        .prepare(
            "SELECT
            CAST(strftime(
                '%s',
                datetime(hour * 3600, 'unixepoch', 'localtime', 'start of day'),
                'utc'
            ) AS INTEGER) / 60 AS bucket_minute,
            SUM(queries),
            SUM(blocked),
            SUM(client_bytes_in + client_bytes_out + upstream_bytes_out + upstream_bytes_in)
         FROM statistics_hourly
         WHERE dimension = 'total' AND value = '' AND hour >= ?1
         GROUP BY date(hour * 3600, 'unixepoch', 'localtime')
         ORDER BY bucket_minute",
        )
        .map_err(|e| format!("准备趋势查询失败：{e}"))?;
    let rows = stmt
        .query_map(params![since], |row| {
            Ok(TrafficBucket {
                minute: read_u64(row, 0)?,
                queries: read_u64(row, 1)?,
                blocked: read_u64(row, 2)?,
                bytes: read_u64(row, 3)?,
            })
        })
        .map_err(|e| format!("读取趋势数据失败：{e}"))?;

    let mut buckets = Vec::new();
    for row in rows {
        buckets.push(row.map_err(|e| format!("解析趋势数据失败：{e}"))?);
    }
    Ok(buckets)
}

pub(super) fn upstream_request_counts(
    conn: &Connection,
    since_hour: u64,
) -> Result<Vec<UpstreamRequestStat>, String> {
    if since_hour == 0 {
        let mut stmt = conn
            .prepare(
                "SELECT value, requests
                 FROM dashboard_summary_stats
                 WHERE scope = 'all' AND dimension = 'upstream' AND requests > 0
                 ORDER BY requests DESC, value ASC
                 LIMIT 200",
            )
            .map_err(|e| format!("准备永久上游请求排行失败：{e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(UpstreamRequestStat {
                    upstream: row.get(0)?,
                    requests: read_u64(row, 1)?,
                })
            })
            .map_err(|e| format!("读取永久上游请求排行失败：{e}"))?;
        return rows
            .map(|row| row.map_err(|e| format!("解析永久上游请求排行失败：{e}")))
            .collect();
    }
    let since = u64_to_db_i64(since_hour, "上游统计起始小时")?;
    let mut stmt = conn
        .prepare(
            "SELECT value, SUM(requests) AS requests
             FROM statistics_hourly
             WHERE dimension = 'upstream' AND hour >= ?1
             GROUP BY value
             HAVING SUM(requests) > 0
             ORDER BY SUM(requests) DESC, value ASC
             LIMIT 200",
        )
        .map_err(|e| format!("准备上游请求排行失败：{e}"))?;
    let rows = stmt
        .query_map(params![since], |row| {
            Ok(UpstreamRequestStat {
                upstream: row.get(0)?,
                requests: read_u64(row, 1)?,
            })
        })
        .map_err(|e| format!("读取上游请求排行失败：{e}"))?;

    let mut stats = Vec::new();
    for row in rows {
        stats.push(row.map_err(|e| format!("解析上游请求排行失败：{e}"))?);
    }
    Ok(stats)
}

pub(super) fn upstream_avg_latency(
    conn: &Connection,
    since_hour: u64,
) -> Result<Vec<UpstreamLatencyStat>, String> {
    if since_hour == 0 {
        let mut stmt = conn
            .prepare(
                "SELECT
                    value,
                    CAST(ROUND(
                        CAST(latency_total_ms AS REAL) / latency_samples
                    ) AS INTEGER)
                 FROM dashboard_summary_stats
                 WHERE scope = 'all'
                   AND dimension = 'upstream'
                   AND latency_samples > 0
                 ORDER BY CAST(latency_total_ms AS REAL) / latency_samples ASC, value ASC
                 LIMIT 200",
            )
            .map_err(|e| format!("准备永久上游响应时间排行失败：{e}"))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(UpstreamLatencyStat {
                    upstream: row.get(0)?,
                    avg_ms: read_u64(row, 1)?,
                })
            })
            .map_err(|e| format!("读取永久上游响应时间排行失败：{e}"))?;
        return rows
            .map(|row| row.map_err(|e| format!("解析永久上游响应时间排行失败：{e}")))
            .collect();
    }
    let since = u64_to_db_i64(since_hour, "上游延迟统计起始小时")?;
    let mut stmt = conn
        .prepare(
            "SELECT
                value,
                CAST(ROUND(
                    CAST(SUM(latency_total_ms) AS REAL) / SUM(latency_samples)
                ) AS INTEGER)
             FROM statistics_hourly
             WHERE dimension = 'upstream' AND hour >= ?1
             GROUP BY value
             HAVING SUM(latency_samples) > 0
             ORDER BY CAST(SUM(latency_total_ms) AS REAL) / SUM(latency_samples) ASC, value ASC
             LIMIT 200",
        )
        .map_err(|e| format!("准备上游响应时间排行失败：{e}"))?;
    let rows = stmt
        .query_map(params![since], |row| {
            Ok(UpstreamLatencyStat {
                upstream: row.get(0)?,
                avg_ms: read_u64(row, 1)?,
            })
        })
        .map_err(|e| format!("读取上游响应时间排行失败：{e}"))?;

    let mut stats = Vec::new();
    for row in rows {
        stats.push(row.map_err(|e| format!("解析上游响应时间排行失败：{e}"))?);
    }
    Ok(stats)
}

/// 按维度取永久流量排行。排的是实际搬运的报文字节，
/// 不含 `cache_saved_bytes`——那是没有发生的流量，混进来会让排名失真。
fn lifetime_traffic_rank(
    conn: &Connection,
    dimension: &'static str,
    label: &str,
) -> Result<HashMap<String, u64>, String> {
    let bytes = "client_bytes_in + client_bytes_out + upstream_bytes_out + upstream_bytes_in";
    let sql = format!(
        "SELECT value, ({bytes}) AS bytes
         FROM dashboard_summary_stats
         WHERE scope = 'all' AND dimension = ?1 AND ({bytes}) > 0
         ORDER BY bytes DESC, value ASC
         LIMIT 200"
    );

    let mut stmt = conn
        .prepare(&sql)
        .map_err(|e| format!("准备{label}查询失败：{e}"))?;
    let mut ranking = HashMap::new();
    let mut rows = stmt
        .query(params![dimension])
        .map_err(|e| format!("读取{label}失败：{e}"))?;
    while let Some(row) = rows.next().map_err(|e| format!("读取{label}失败：{e}"))? {
        let value: String = row.get(0).map_err(|e| format!("解析{label}失败：{e}"))?;
        if value.is_empty() {
            continue;
        }
        ranking.insert(
            value,
            read_u64(row, 1).map_err(|e| format!("解析{label}失败：{e}"))?,
        );
    }
    Ok(ranking)
}

#[derive(Debug, Default)]
pub(crate) struct ClientCounts {
    pub ip: String,
    pub queries: u64,
    pub blocked: u64,
    pub client_bytes: u64,
    pub upstream_bytes: u64,
    pub cache_saved_bytes: u64,
}
impl super::Database {
    pub(crate) fn client_counts_window(
        &self,
        hours: u32,
        permanent: bool,
        anonymize: bool,
        limit: usize,
    ) -> Result<(usize, Vec<ClientCounts>), String> {
        let conn = self.lock_read()?;
        if anonymize {
            conn.create_scalar_function(
                "client_network",
                1,
                rusqlite::functions::FunctionFlags::SQLITE_DETERMINISTIC,
                |ctx| Ok(super::anonymize_ip(&ctx.get::<String>(0)?)),
            )
            .map_err(|e| e.to_string())?;
        }
        let key = if anonymize {
            "client_network(value)"
        } else {
            "value"
        };
        let (table, condition) = if hours == 0 && permanent {
            ("dashboard_summary_stats", "scope='all' AND ?1=0")
        } else {
            ("statistics_hourly", "hour>=?1")
        };
        let since = if hours == 0 {
            0
        } else {
            super::unix_now().saturating_sub(u64::from(hours) * 3600) / 3600
        };
        let sql=format!("SELECT {key},SUM(queries),SUM(blocked),SUM(client_bytes_in),SUM(client_bytes_out),SUM(upstream_bytes_in),SUM(upstream_bytes_out),SUM(cache_saved_bytes),COUNT(*) OVER ()
            FROM {table} WHERE dimension='client' AND {condition} GROUP BY 1 ORDER BY SUM(queries) DESC,1 ASC LIMIT ?2");
        let mut stmt = conn.prepare(&sql).map_err(|e| e.to_string())?;
        let records = stmt
            .query_map(
                params![
                    u64_to_db_i64(since, "统计起始小时")?,
                    i64::try_from(limit.max(1)).map_err(|e| e.to_string())?
                ],
                |row| {
                    Ok((
                        read_u64(row, 8)?,
                        ClientCounts {
                            ip: row.get(0)?,
                            queries: read_u64(row, 1)?,
                            blocked: read_u64(row, 2)?,
                            client_bytes: read_u64(row, 3)? + read_u64(row, 4)?,
                            upstream_bytes: read_u64(row, 5)? + read_u64(row, 6)?,
                            cache_saved_bytes: read_u64(row, 7)?,
                        },
                    ))
                },
            )
            .map_err(|e| e.to_string())?;
        let mut total = 0;
        let mut clients = Vec::new();
        for row in records {
            let (count, client) = row.map_err(|e| e.to_string())?;
            total = usize::try_from(count).map_err(|e| e.to_string())?;
            if clients.len() < limit {
                clients.push(client);
            }
        }
        Ok((total, clients))
    }
}
