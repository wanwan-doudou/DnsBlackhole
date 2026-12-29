use super::*;

const MAX_TASKS: usize = 64;
const MAX_TASK_ID_BYTES: usize = 128;

struct Reservation {
    task_id: String,
    ticket: String,
    revision: u64,
    cancelled: bool,
}

// 登记、取消、发布、终结共享一把短锁。下载线程只读原子取消标志，不持有这把锁。
#[derive(Default)]
pub(super) struct FilterUpdates {
    progress: FilterUpdateProgressState,
    reservations: VecDeque<Reservation>,
    pre_cancelled: VecDeque<String>,
}

impl FilterUpdates {
    fn task(&mut self, id: &str) -> Option<&mut FilterUpdateTask> {
        self.progress
            .recent_tasks
            .iter_mut()
            .find(|task| task.task_id == id)
    }

    fn validate_id(id: &str) -> Result<(), String> {
        if id.trim().is_empty() || id.len() > MAX_TASK_ID_BYTES {
            return Err("过滤清单更新任务 ID 无效".into());
        }
        Ok(())
    }
}

impl AppState {
    fn lock_filter_updates(&self) -> Result<std::sync::MutexGuard<'_, FilterUpdates>, String> {
        self.filter_updates
            .lock()
            .map_err(|_| "过滤清单更新任务状态异常".into())
    }

    pub(crate) fn filter_update_progress(&self) -> Result<FilterUpdateProgressState, String> {
        Ok(self.lock_filter_updates()?.progress.clone())
    }

    // 先发放一次性凭据，再接收完整配置。未使用的凭据被撤销、淘汰或服务重启后，迟到的写入均失效。
    pub(crate) fn prepare_filter_update(&self, task_id: String) -> Result<String, String> {
        FilterUpdates::validate_id(&task_id)?;
        let mut updates = self.lock_filter_updates()?;
        if updates.task(&task_id).is_some()
            || updates.reservations.iter().any(|r| r.task_id == task_id)
        {
            return Err("过滤清单更新任务 ID 重复".into());
        }
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let ticket = format!(
            "{}-{nonce}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        if updates.reservations.len() >= MAX_TASKS {
            updates.reservations.pop_front();
        }
        updates.reservations.push_back(Reservation {
            task_id,
            ticket: ticket.clone(),
            revision: self.config_revision.load(Ordering::Acquire),
            cancelled: false,
        });
        Ok(ticket)
    }

    // 只有尚未入队的请求能被作废。若入队抢先完成，直接返回真实进度，绝不取消已接收的任务。
    pub(crate) fn close_filter_update_ticket(
        &self,
        task_id: &str,
        ticket: &str,
    ) -> Result<FilterUpdateProgressState, String> {
        FilterUpdates::validate_id(task_id)?;
        let mut updates = self.lock_filter_updates()?;
        if updates.task(task_id).is_some() {
            return Ok(updates.progress.clone());
        }
        if let Some(i) = updates
            .reservations
            .iter()
            .position(|r| r.task_id == task_id)
        {
            if updates.reservations[i].ticket != ticket {
                return Err("过滤清单更新登记凭据不匹配".into());
            }
            updates.reservations.remove(i);
        }
        updates.pre_cancelled.retain(|id| id != task_id);
        let mut snapshot = updates.progress.clone();
        snapshot.closed_task_id = Some(task_id.to_owned());
        Ok(snapshot)
    }

    pub(super) fn queue_filter_update(
        &self,
        task_id: Option<&str>,
        ticket: Option<&str>,
    ) -> Result<u64, String> {
        let revision = self.config_revision.load(Ordering::Acquire);
        let Some(id) = task_id else {
            return if ticket.is_some() {
                Err("缺少过滤清单更新任务 ID".into())
            } else {
                Ok(revision)
            };
        };
        FilterUpdates::validate_id(id)?;
        let mut updates = self.lock_filter_updates()?;
        if updates.task(id).is_some() {
            return Err("过滤清单更新任务 ID 重复".into());
        }
        let reservation = updates.reservations.iter().position(|r| r.task_id == id);
        let (revision, cancelled) = match (reservation, ticket) {
            (Some(i), Some(ticket)) if updates.reservations[i].ticket == ticket => {
                let reservation = updates.reservations.remove(i).unwrap();
                (reservation.revision, reservation.cancelled)
            }
            (None, None) => (revision, false),
            _ => return Err("过滤清单更新登记凭据已失效，请重新发起更新".into()),
        };
        // 只淘汰终态，排队和运行中的任务决不因新请求而消失。
        let tasks = &mut updates.progress.recent_tasks;
        if tasks.len() >= MAX_TASKS {
            let i = tasks
                .iter()
                .position(|t| t.phase == FilterTaskPhase::Finished)
                .ok_or("过滤清单更新排队已满，请稍后重试")?;
            tasks.remove(i);
        }
        let cancel_requested = cancelled || updates.pre_cancelled.iter().any(|item| item == id);
        updates.pre_cancelled.retain(|item| item != id);
        updates.progress.recent_tasks.push_back(FilterUpdateTask {
            task_id: id.to_owned(),
            phase: FilterTaskPhase::Queued,
            cancel_requested,
            config_committed: false,
            succeeded: false,
        });
        Ok(revision)
    }

    pub(crate) fn request_filter_update_cancel(
        &self,
        task_id: Option<&str>,
    ) -> Result<FilterUpdateProgressState, String> {
        let mut updates = self.lock_filter_updates()?;
        if let Some(id) = task_id {
            FilterUpdates::validate_id(id)?;
            if let Some(task) = updates.task(id) {
                if task.phase != FilterTaskPhase::Finished {
                    task.cancel_requested = true;
                }
            } else if let Some(reservation) =
                updates.reservations.iter_mut().find(|r| r.task_id == id)
            {
                reservation.cancelled = true;
            } else if !updates.pre_cancelled.iter().any(|item| item == id) {
                if updates.pre_cancelled.len() >= MAX_TASKS {
                    updates.pre_cancelled.pop_front();
                }
                updates.pre_cancelled.push_back(id.to_owned());
            }
            if updates.progress.task_id.as_deref() != Some(id) {
                return Ok(updates.progress.clone());
            }
        }
        // 无 ID 仅供旧调用方取消当前任务。
        if updates.progress.running {
            if let Some(id) = updates.progress.task_id.clone()
                && let Some(task) = updates.task(&id)
            {
                task.cancel_requested = true;
            }
            self.filter_update_cancel.store(true, Ordering::Release);
            updates.progress.cancel_requested = true;
        }
        Ok(updates.progress.clone())
    }

    pub(super) fn begin_filter_update(&self, task_id: Option<&str>) -> Result<bool, String> {
        let mut updates = self.lock_filter_updates()?;
        let cancelled = if let Some(id) = task_id {
            let task = updates.task(id).ok_or("过滤清单更新任务未登记")?;
            task.phase = FilterTaskPhase::Running;
            task.cancel_requested
        } else {
            false
        };
        self.filter_update_cancel
            .store(cancelled, Ordering::Release);
        let progress = &mut updates.progress;
        progress.running = true;
        progress.task_id = task_id.map(str::to_owned);
        progress.cancel_requested = cancelled;
        progress.config_committed = false;
        progress.total = 0;
        progress.completed = 0;
        progress.updated = 0;
        progress.failed = 0;
        Ok(cancelled)
    }

    pub(super) fn mark_filter_update_config_committed(&self) {
        if let Ok(mut updates) = self.lock_filter_updates() {
            updates.progress.config_committed = true;
            if let Some(id) = updates.progress.task_id.clone()
                && let Some(task) = updates.task(&id)
            {
                task.config_committed = true;
            }
        }
    }

    pub(super) fn record_filter_update_progress(&self, update: filters::FilterUpdateProgress) {
        if let Ok(mut updates) = self.lock_filter_updates() {
            let progress = &mut updates.progress;
            progress.total = update.total;
            progress.completed = update.completed;
            progress.updated = update.updated;
            progress.failed = update.failed;
        }
    }

    pub(super) fn finish_filter_update(&self, succeeded: bool) {
        if let Ok(mut updates) = self.lock_filter_updates() {
            updates.progress.running = false;
            if let Some(id) = updates.progress.task_id.take() {
                if let Some(task) = updates.task(&id) {
                    task.phase = FilterTaskPhase::Finished;
                    task.succeeded = succeeded;
                }
                updates.progress.last_finished_task_id = Some(id);
                updates.progress.last_finished_config_committed = updates.progress.config_committed;
                updates.progress.last_finished_succeeded = succeeded;
            }
        }
    }
}
