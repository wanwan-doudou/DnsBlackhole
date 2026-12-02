use super::*;

impl Database {
    pub fn prune_expired(
        &self,
        query_log_retention_hours: u32,
        statistics_retention_hours: u32,
        security_event_retention_hours: u32,
    ) -> Result<(), String> {
        let now = unix_now();
        let query_since_raw = now.saturating_sub(u64::from(query_log_retention_hours) * 3600);
        let query_since = u64_to_db_i64(query_since_raw, "日志清理时间戳")?;
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("创建查询数据清理事务失败：{e}"))?;
        let pruned_logs = tx
            .execute(
                "DELETE FROM query_logs WHERE timestamp < ?1",
                params![query_since],
            )
            .map_err(|e| format!("清理查询日志失败：{e}"))?;
        // 永久累计由 dashboard_summary_stats 精确保留。小时明细只需覆盖配置允许的
        // 最大有限窗口，这既限制高基数域名按小时持续膨胀，也保证用户之后切换到
        // 任一合法有限保留期时仍能得到完整结果。
        let detail_retention_hours = if statistics_retention_hours == 0 {
            MAX_STATISTICS_RETENTION_HOURS
        } else {
            statistics_retention_hours
        };
        let statistics_since_raw = now.saturating_sub(u64::from(detail_retention_hours) * 3600);
        let statistics_since_hour = u64_to_db_i64(statistics_since_raw / 3600, "统计清理小时")?;
        let traffic_since_hour = u64_to_db_i64(
            now.saturating_sub(TRAFFIC_RETENTION_HOURS * 3600) / 3600,
            "趋势清理小时",
        )?;
        let total_since_hour = statistics_since_hour.min(traffic_since_hour);
        let legacy_statistics_since_minute =
            u64_to_db_i64(statistics_since_raw / 60, "旧统计清理分钟")?;
        tx.execute(
            "DELETE FROM statistics_hourly
             WHERE dimension != 'total' AND hour < ?1",
            params![statistics_since_hour],
        )
        .map_err(|e| format!("清理小时统计失败：{e}"))?;
        tx.execute(
            "DELETE FROM statistics_hourly
             WHERE dimension = 'total' AND hour < ?1",
            params![total_since_hour],
        )
        .map_err(|e| format!("清理趋势统计失败：{e}"))?;
        // 旧版本分钟统计不再读取，随明细保留窗口逐步清理，避免升级时制造大事务。
        tx.execute(
            "DELETE FROM query_log_minute_stats WHERE minute < ?1",
            params![legacy_statistics_since_minute],
        )
        .map_err(|e| format!("清理分钟统计失败：{e}"))?;
        tx.execute(
            "DELETE FROM query_log_domain_stats WHERE minute < ?1",
            params![legacy_statistics_since_minute],
        )
        .map_err(|e| format!("清理域名统计失败：{e}"))?;
        tx.execute(
            "DELETE FROM query_log_upstream_stats WHERE minute < ?1",
            params![legacy_statistics_since_minute],
        )
        .map_err(|e| format!("清理上游统计失败：{e}"))?;
        tx.execute(
            "DELETE FROM query_log_client_stats WHERE minute < ?1",
            params![legacy_statistics_since_minute],
        )
        .map_err(|e| format!("清理客户端统计失败：{e}"))?;
        tx.execute(
            "DELETE FROM query_log_blocklist_stats WHERE minute < ?1",
            params![legacy_statistics_since_minute],
        )
        .map_err(|e| format!("清理黑名单统计失败：{e}"))?;
        let security_since = u64_to_db_i64(
            now.saturating_sub(u64::from(security_event_retention_hours) * 3600),
            "安全事件清理时间戳",
        )?;
        tx.execute(
            "DELETE FROM security_events WHERE last_seen_at < ?1",
            params![security_since],
        )
        .map_err(|e| format!("清理安全事件失败：{e}"))?;
        tx.commit()
            .map_err(|e| format!("提交查询数据清理失败：{e}"))?;
        // external content 的 FTS 删除会留下旧倒排段。正数 merge 可能因没有足够
        // 同层段而空转；维护已移到后台线程，因此直接 optimize，确保删除记录回收，
        // 同时不再由日志分页或状态查询触发这项重写工作。
        if pruned_logs > 0
            && let Err(error) = optimize_query_log_search(&conn)
        {
            eprintln!("压缩查询日志搜索索引失败：{error}");
        }
        self.truncate_oversized_wal(&conn);
        Ok(())
    }

    pub(super) fn truncate_oversized_wal_at_startup(&self) {
        let started = Instant::now();
        let Ok(conn) = self.lock() else {
            return;
        };
        if self.truncate_oversized_wal(&conn) {
            crate::performance::log_service("数据库启动", "WAL 空间回收", started);
        }
    }

    pub(super) fn maintain_wal_if_due(&self, conn: &Connection) {
        let now = unix_now();
        let previous = self.last_wal_maintenance_at.load(Ordering::Relaxed);
        if now.saturating_sub(previous) < WAL_MAINTENANCE_INTERVAL_SECONDS {
            return;
        }
        let oversized = self
            .wal_path
            .as_ref()
            .and_then(|path| fs::metadata(path).ok())
            .is_some_and(|metadata| metadata.len() > WAL_TRUNCATE_THRESHOLD_BYTES);
        if !oversized {
            self.last_wal_maintenance_at.store(now, Ordering::Relaxed);
            return;
        }
        let completed = self.truncate_oversized_wal(conn);
        let next_base = if completed {
            now
        } else {
            now.saturating_sub(
                WAL_MAINTENANCE_INTERVAL_SECONDS.saturating_sub(WAL_MAINTENANCE_RETRY_SECONDS),
            )
        };
        self.last_wal_maintenance_at
            .store(next_base, Ordering::Relaxed);
    }

    pub(super) fn truncate_oversized_wal(&self, conn: &Connection) -> bool {
        let Some(wal_path) = self.wal_path.as_ref() else {
            return false;
        };
        let Ok(metadata) = fs::metadata(wal_path) else {
            return false;
        };
        if metadata.len() <= WAL_TRUNCATE_THRESHOLD_BYTES {
            return false;
        }

        match self.checkpoint_and_truncate_wal(conn) {
            Ok(result) if result.completed() => true,
            Ok(result) => {
                log_database_warning(&format!(
                    "数据库 WAL 检查点未完成，将自动重试：busy={}，WAL 帧={}，已回写帧={}",
                    result.busy, result.log_frames, result.checkpointed_frames
                ));
                false
            }
            Err(error) => {
                log_database_warning(&format!("回收数据库 WAL 空间失败：{error}"));
                false
            }
        }
    }

    pub(super) fn checkpoint_and_truncate_wal(
        &self,
        conn: &Connection,
    ) -> Result<WalCheckpointResult, String> {
        // 阻止新的内部读取并等待现有按次只读连接关闭，保证长期运行时
        // 不会由服务自身的读快照持续阻塞 TRUNCATE。
        let _read_guard = self
            .read_gate
            .write()
            .map_err(|_| "数据库读取门闩已损坏".to_string())?;
        run_checkpoint_and_truncate(conn, DATABASE_BUSY_TIMEOUT)
    }

    /// 重建数据库文件，回收 DELETE 后残留的空闲页并归还磁盘。
    /// SQLite 的 DELETE 只把页放入 freelist、不收缩文件；用户缩短保留时间、
    /// 清理大量历史日志后调用此方法，磁盘占用才会真正下降。
    pub fn vacuum(&self) -> Result<(), String> {
        let conn = self.lock()?;
        let _read_guard = self
            .read_gate
            .write()
            .map_err(|_| "数据库读取门闩已损坏".to_string())?;
        // VACUUM 不会合并 FTS5 的删除记录；大量日志清理后先压缩倒排段，
        // 避免搜索已删除关键词时仍遍历旧 posting list。
        optimize_query_log_search(&conn)?;
        conn.execute_batch("VACUUM")
            .map_err(|e| format!("压缩数据库失败：{e}"))?;
        // VACUUM 经由 WAL 重写数据，随后显式检查点并截断，确保 -wal 文件占用同步下降
        let _ = run_checkpoint_and_truncate(&conn, DATABASE_BUSY_TIMEOUT);
        Ok(())
    }

    /// 定时清理后按需回收：仅当空闲页(freelist)堆积超过阈值时才整库 VACUUM。
    /// 稳态下空闲页会被新日志复用、占比很低，不会触发；只有长期定时删除
    /// 导致空闲堆积过多时才压缩一次，避免每轮清理都为极小收益重写整库。
    /// 返回是否执行了压缩。
    pub fn vacuum_if_bloated(&self) -> Result<bool, String> {
        // 先在独立作用域内读取空闲页指标并释放写连接，避免下面 vacuum() 重复加锁死锁
        let bloated = {
            let conn = self.lock()?;
            let freelist: i64 = conn
                .query_row("PRAGMA freelist_count", [], |row| row.get(0))
                .map_err(|e| format!("读取数据库空闲页数失败：{e}"))?;
            let page_count: i64 = conn
                .query_row("PRAGMA page_count", [], |row| row.get(0))
                .map_err(|e| format!("读取数据库总页数失败：{e}"))?;
            let page_size: i64 = conn
                .query_row("PRAGMA page_size", [], |row| row.get(0))
                .map_err(|e| format!("读取数据库页大小失败：{e}"))?;
            freelist_is_bloated(freelist, page_count, page_size)
        };
        if bloated {
            self.vacuum()?;
        }
        Ok(bloated)
    }
}

pub(super) fn wal_path_for_database(database_path: &Path) -> PathBuf {
    let mut path = database_path.as_os_str().to_os_string();
    path.push("-wal");
    path.into()
}

pub(super) fn run_checkpoint_and_truncate(
    conn: &Connection,
    wait: Duration,
) -> Result<WalCheckpointResult, String> {
    conn.busy_timeout(wait)
        .map_err(|e| format!("设置 WAL 回收等待策略失败：{e}"))?;
    let checkpoint_result = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
            Ok(WalCheckpointResult {
                busy: row.get(0)?,
                log_frames: row.get(1)?,
                checkpointed_frames: row.get(2)?,
            })
        })
        .map_err(|e| format!("执行 WAL 检查点失败：{e}"));
    let restore_result = conn
        .busy_timeout(DATABASE_BUSY_TIMEOUT)
        .map_err(|e| format!("恢复数据库等待超时失败：{e}"));

    match (checkpoint_result, restore_result) {
        (Ok(result), Ok(())) => Ok(result),
        (Err(error), _) | (_, Err(error)) => Err(error),
    }
}

/// 判断空闲页是否堆积到值得整库压缩：绝对空闲空间和占比都超过阈值才返回 true。
/// 双阈值避免小库频繁重写，也避免大库里少量空闲误触发。
pub(super) fn freelist_is_bloated(freelist_pages: i64, page_count: i64, page_size: i64) -> bool {
    if freelist_pages <= 0 || page_count <= 0 || page_size <= 0 {
        return false;
    }
    let free_bytes = (freelist_pages as u64).saturating_mul(page_size as u64);
    let ratio = freelist_pages as f64 / page_count as f64;
    free_bytes >= VACUUM_FREELIST_MIN_BYTES && ratio >= VACUUM_FREELIST_MIN_RATIO
}
