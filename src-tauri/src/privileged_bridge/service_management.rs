use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};

use objc2_foundation::{NSError, NSString};
use objc2_service_management::{SMAppService, SMAppServiceStatus};

use super::{HelloResult, MacosServiceState, MacosServiceStatus, ServiceClient};

const SERVICE_PLIST_NAME: &str = "com.dnsblackhole.app.service.plist";
const SERVICE_LABEL: &str = "com.dnsblackhole.app.service";
const LAUNCHCTL_BIN: &str = "/bin/launchctl";
const EXPECTED_SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");
const PROBE_INTERVAL: Duration = Duration::from_millis(250);
const INITIAL_PROBE_ATTEMPTS: usize = 4;
const RESTART_PROBE_ATTEMPTS: usize = 20;
const SERVICE_TRANSITION_ATTEMPTS: usize = 20;
const REGISTER_ATTEMPTS: usize = 6;
// 注销后系统的后台任务管理（BTM）传播新状态可能需要数秒，重试间隔要比探测间隔更宽。
const REGISTER_RETRY_INTERVAL: Duration = Duration::from_millis(500);

/// launchd 为后台服务保存的作业状态快照。
///
/// 应用升级替换 bundle 内的 helper 后，socket 不存在既可能是“daemon 正在启动”，
/// 也可能是“launchd 用旧版本记录的启动约束（LWCR，按 helper cdhash 固定）拒绝执行”。
/// 二者只能靠作业状态区分，而 `launchctl print` 是唯一无需 root 就能读到的判据。
#[derive(Debug, Default, PartialEq, Eq)]
struct LaunchdJob {
    job_state: Option<String>,
    parent_version: Option<String>,
    last_exit: Option<String>,
}

impl LaunchdJob {
    /// 读取当前后台服务的 launchd 作业状态；作业不存在（未注册或已被 bootout）时返回 None。
    fn read() -> Option<Self> {
        let output = Command::new(LAUNCHCTL_BIN)
            .args(["print", &format!("system/{SERVICE_LABEL}")])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(Self::parse(&String::from_utf8_lossy(&output.stdout)))
    }

    fn parse(text: &str) -> Self {
        let mut job = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.trim().split_once('=') else {
                continue;
            };
            let value = value.trim().to_string();
            match key.trim() {
                "job state" => job.job_state = Some(value),
                "parent bundle version" => job.parent_version = Some(value),
                "last exit code" => job.last_exit = Some(value),
                _ => {}
            }
        }
        job
    }

    /// launchd 是否已放弃拉起 helper。
    /// EX_CONFIG(78) 表示程序无法执行，与 `job state = spawn failed` 是同一故障的两种呈现，
    /// 作业状态缺失时用它兜底。
    fn is_spawn_failed(&self) -> bool {
        match self.job_state.as_deref() {
            Some("running") | Some("spawn scheduled") => false,
            Some("spawn failed") => true,
            _ => self
                .last_exit
                .as_deref()
                .is_some_and(|code| code.starts_with("78")),
        }
    }

    /// 需要注销重装才能刷新启动约束：launchd 记下的约束（LWCR，按 helper cdhash 固定）
    /// 来自上一次注册，而 BTM 对已存在条目只复用旧记录（实机日志证实），
    /// 就地 register 不会重算，只有注销重装才能让 launchd 接受当前 bundle 内的 helper。
    /// 重复触发由 `AUTO_RESET_ATTEMPTED` 限制为每个应用进程一次。
    fn needs_registration_reset(&self) -> bool {
        self.is_spawn_failed()
    }
}

/// 应用启动时同步后台服务状态。
/// 已获批启用的旧版服务在应用升级后被请求自行退出，由 KeepAlive 用当前 bundle 重新拉起；
/// 但升级替换 helper 后，launchd 记录的启动约束（按 helper cdhash 固定）必然失效，
/// 表现就是作业永久 `spawn failed`。此时只能注销重装（macOS 26 会丢失用户批准，
/// 由 `approval_reset` 引导前端重新授权）；其余情况保持只读探测与温和重启。
pub fn ensure_macos_service_current() -> Result<MacosServiceStatus, String> {
    ensure_macos_service_with(INITIAL_PROBE_ATTEMPTS)
}

fn ensure_macos_service_with(probe_attempts: usize) -> Result<MacosServiceStatus, String> {
    let raw = current_raw_status();
    if raw != SMAppServiceStatus::Enabled {
        return Ok(status_from_raw(raw));
    }

    match probe_service(probe_attempts) {
        Ok(hello) if service_is_current(&hello) => Ok(status_with_runtime(raw, Some(hello))),
        Ok(stale) => {
            // 同协议的旧服务可自行退出，由 KeepAlive 使用更新后的 bundle 重新拉起。
            let _ = ServiceClient::request_restart();
            match wait_for_current_service(RESTART_PROBE_ATTEMPTS) {
                Ok(hello) => Ok(status_with_runtime(current_raw_status(), Some(hello))),
                // 旧服务退出后 launchd 拉不动新 helper（启动约束仍按旧 cdhash 固定）
                Err(_) => match LaunchdJob::read() {
                    Some(job) if job.needs_registration_reset() => reset_registration_status(),
                    _ => Ok(status_with_runtime(current_raw_status(), Some(stale))),
                },
            }
        }
        Err(_) => match LaunchdJob::read() {
            // 探测失败 + 作业被判 spawn failed：升级后旧约束仍在拦当前 helper。
            Some(job) if job.needs_registration_reset() => reset_registration_status(),
            _ => Ok(status_with_runtime(raw, None)),
        },
    }
}

/// 自动修复在每个应用进程里只允许尝试一次：注销会清掉用户在系统设置里的批准，
/// 反复尝试只会让用户不断重新授权却没有任何改善。
static AUTO_RESET_ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// 注销重装后只有批准确实失效或服务尚未就绪时，才需要弹出系统设置引导重新授权；
/// 若新系统保留了批准且服务已正常响应，无需打扰用户。
fn needs_approval_prompt(status: &MacosServiceStatus) -> bool {
    status.requires_approval || !status.enabled || status.service_version.is_none()
}

/// 注销重装后重新取状态：部分 macOS 版本（如 macOS 26）注销会丢掉用户批准，
/// 仅在批准失效或服务仍未就绪时置 `approval_reset`，让前端引导用户去系统设置重新授权。
fn reset_registration_status() -> Result<MacosServiceStatus, String> {
    if AUTO_RESET_ATTEMPTED.swap(true, Ordering::AcqRel) {
        return Ok(status_with_runtime(current_raw_status(), None));
    }
    reset_registration()?;
    let raw = current_raw_status();
    let hello = (raw == SMAppServiceStatus::Enabled)
        .then(|| probe_service(RESTART_PROBE_ATTEMPTS).ok())
        .flatten();
    let mut status = status_with_runtime(raw, hello);
    status.approval_reset = needs_approval_prompt(&status);
    Ok(status)
}

pub(crate) fn macos_service_snapshot() -> MacosServiceStatus {
    let raw = current_raw_status();
    let hello = (raw == SMAppServiceStatus::Enabled)
        .then(ServiceClient::probe)
        .and_then(Result::ok);
    let mut status = status_with_runtime(raw, hello);
    // 仅在“已启用却连不上”这种歧义状态下才去读 launchd 作业，避免频繁派生子进程。
    status.blocked_by_launchd = status.enabled
        && status.service_version.is_none()
        && LaunchdJob::read().is_some_and(|job| job.is_spawn_failed());
    status
}

pub fn macos_service_install(force: bool) -> Result<MacosServiceStatus, String> {
    cleanup_legacy_launch_agent();
    let reset = matches!(register_service(force)?, Registration::Reset);
    // 刚注册的服务由 launchd 首次拉起：AMFI 校验双架构二进制、初始化数据目录与
    // 数据库都需要时间，用重启级探测窗口等待就绪，避免把启动中的服务误判为异常、
    // 引导用户反复点击“安装或修复”。
    let mut status = ensure_macos_service_with(RESTART_PROBE_ATTEMPTS)?;
    status.approval_reset |= reset && needs_approval_prompt(&status);
    Ok(status)
}

pub fn macos_service_uninstall() -> Result<MacosServiceStatus, String> {
    cleanup_legacy_launch_agent();
    let service = daemon_service();
    let current = unsafe { service.status() };
    if current != SMAppServiceStatus::NotRegistered && current != SMAppServiceStatus::NotFound {
        let backup_exists = || {
            super::macos_system_dns::backup_exists(std::path::Path::new(
                super::daemon::SYSTEM_DATA_DIR,
            ))
        };
        let _guard = if current == SMAppServiceStatus::Enabled {
            match ServiceClient::lock_macos_uninstall() {
                Ok(stream) => Some(stream),
                // 升级前的守护进程没有接管能力，或守护进程已被系统启动约束拒绝、
                // 根本连不上：确认磁盘也无恢复记录后允许直接注销，否则用户会被永久卡死。
                Err(e)
                    if !backup_exists()?
                        && (e.contains("未知的后台服务方法") || is_service_unreachable(&e)) =>
                {
                    None
                }
                Err(e) => return Err(e),
            }
        } else {
            if backup_exists()? {
                return Err("请先批准并启动后台服务以恢复已接管的系统 DNS".into());
            }
            None
        };
        unsafe { service.unregisterAndReturnError() }
            .map_err(|error| service_error("卸载 macOS DNS 后台服务失败", &error))?;
        if wait_for_service_stopped(&service) == SMAppServiceStatus::Enabled {
            return Err("卸载 macOS DNS 后台服务超时，服务仍处于启用状态".to_string());
        }
    }
    Ok(status_from_raw(unsafe { service.status() }))
}

pub fn macos_service_open_settings() {
    unsafe { SMAppService::openSystemSettingsLoginItems() };
}

/// 早期开发版本曾用用户级 LaunchAgent 注册后台任务：
/// ~/Library/LaunchAgents/DnsBlackhole.plist 的 ProgramArguments 指向 GUI 主程序。
/// 残留任务会在每次登录时被 launchd 拉起主程序，且应用更新后 ad-hoc 签名的
/// cdhash 变化会触发 Launch Constraint Violation（SIGKILL）崩溃。
/// 仅在确认 plist 由本项目写入时清理（bootout 后删除文件），失败不阻断主流程。
pub(crate) fn cleanup_legacy_launch_agent() {
    let Some(home) = std::env::var_os("HOME") else {
        return;
    };
    let plist_path = PathBuf::from(home).join("Library/LaunchAgents/DnsBlackhole.plist");
    let Ok(content) = fs::read_to_string(&plist_path) else {
        return;
    };
    if !is_legacy_agent_plist(&content) {
        return;
    }
    let uid = unsafe { libc::getuid() };
    let _ = Command::new("launchctl")
        .args(["bootout", &format!("gui/{uid}/DnsBlackhole")])
        .status();
    if let Err(error) = fs::remove_file(&plist_path) {
        eprintln!("清理旧版 DnsBlackhole LaunchAgent 失败：{error}");
    }
}

fn is_legacy_agent_plist(content: &str) -> bool {
    content.contains("<string>DnsBlackhole</string>")
        && content.contains("DnsBlackhole.app/Contents/MacOS/dnsblackhole")
}

/// 本次注册动作的形态，用于决定是否需要引导用户重新授权。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Registration {
    /// 已注册/待批准，未做任何变更
    Unchanged,
    /// 就地注册（保留用户批准）
    Registered,
    /// 注销后重新注册（macOS 26 会丢掉用户批准，需要重新授权）
    Reset,
}

fn register_service(force: bool) -> Result<Registration, String> {
    let service = daemon_service();
    let current = unsafe { service.status() };
    if current == SMAppServiceStatus::RequiresApproval {
        return Ok(Registration::Unchanged);
    }
    if current == SMAppServiceStatus::Enabled && !force {
        return Ok(Registration::Unchanged);
    }
    // 即便强制修复也不默认注销：macOS 26 的 unregister 会连同用户在系统设置中的
    // 批准状态一起销毁，重新注册后服务回到待批准、daemon 被停掉（实机日志证实）。
    // 但就地 register 对已存在的条目只会复用 BTM 旧记录（实机日志 found existing item），
    // 启动约束（LWCR）不会重算，所以只有旧约束已经让 launchd 放弃拉起 helper 时才注销重装。
    if current == SMAppServiceStatus::Enabled && force_repair_requires_reset() {
        reset_registration()?;
        return Ok(Registration::Reset);
    }

    register_service_with_retries()?;
    Ok(Registration::Registered)
}

/// 强制修复是否必须注销重装。
/// 运行中的作业说明启动约束有效，服务只是暂时探测不到（例如 daemon 正在加载规则），
/// 此时注销只会白白毁掉用户批准；其余形态（spawn failed、作业已消失）就地 register
/// 都修不了，以服务是否可达为准。
fn force_repair_requires_reset() -> bool {
    match LaunchdJob::read() {
        Some(job) if job.job_state.as_deref() == Some("running") => false,
        Some(job) if job.is_spawn_failed() => true,
        _ => ServiceClient::probe().is_err(),
    }
}

/// 注销后重新注册：注销会清掉 BTM 里记录的启动约束（LWCR）与 launchd 作业，
/// 重新注册时按当前 bundle 内的 helper 重算约束（修复升级后 spawn failed 的唯一途径）。
fn reset_registration() -> Result<(), String> {
    let service = daemon_service();
    let current = unsafe { service.status() };
    if current != SMAppServiceStatus::NotRegistered && current != SMAppServiceStatus::NotFound {
        unsafe { service.unregisterAndReturnError() }
            .map_err(|error| service_error("重置 macOS DNS 后台服务失败", &error))?;
        if wait_for_service_stopped(&service) == SMAppServiceStatus::Enabled {
            return Err("注销 macOS DNS 后台服务超时，服务仍处于启用状态".to_string());
        }
        // Apple 的 Service Management 在注销完成后仍可能短暂拒绝重新注册。
        thread::sleep(REGISTER_RETRY_INTERVAL);
    }
    register_service_with_retries()
}

fn register_service_with_retries() -> Result<(), String> {
    let service = daemon_service();
    let mut last_error = "注册 macOS DNS 后台服务失败".to_string();
    for attempt in 0..REGISTER_ATTEMPTS {
        match unsafe { service.registerAndReturnError() } {
            Ok(()) => return Ok(()),
            Err(error) => {
                last_error = service_error("注册 macOS DNS 后台服务失败", &error);
                // “已注册”类报错在下面按最终状态判定成功即可
                let current = unsafe { service.status() };
                if current == SMAppServiceStatus::Enabled
                    || current == SMAppServiceStatus::RequiresApproval
                {
                    return Ok(());
                }
            }
        }
        if attempt + 1 < REGISTER_ATTEMPTS {
            thread::sleep(REGISTER_RETRY_INTERVAL);
        }
    }
    // 走到这里说明注册既没成功也没进入待批准状态，即注册请求本身被系统拒绝，
    // 常见于后台任务管理数据库状态异常，重试无法自愈，只能引导用户手动恢复。
    Err(format!(
        "{last_error}。注册未进入待批准状态，系统可能拒绝了本应用的注册资格：\
        请重启 Mac 后再点击“安装或修复”；若仍失败，在终端执行 sudo sfltool resetbtm \
        并重启后重新安装（该命令会重置所有应用的后台项批准状态）"
    ))
}

/// 连接层失败（IPC socket 不存在或无人监听）说明守护进程根本没在运行，
/// 此时无法通过 IPC 请求“先恢复系统 DNS 再注销”，只能靠磁盘上的备份记录判断。
fn is_service_unreachable(error: &str) -> bool {
    error.contains("无法连接 DNS 后台服务")
}

fn wait_for_service_stopped(service: &SMAppService) -> SMAppServiceStatus {
    for attempt in 0..SERVICE_TRANSITION_ATTEMPTS {
        let current = unsafe { service.status() };
        if current != SMAppServiceStatus::Enabled {
            return current;
        }
        if attempt + 1 < SERVICE_TRANSITION_ATTEMPTS {
            thread::sleep(PROBE_INTERVAL);
        }
    }
    unsafe { service.status() }
}

fn probe_service(attempts: usize) -> Result<HelloResult, String> {
    let mut last_error = "后台服务尚未响应".to_string();
    for attempt in 0..attempts.max(1) {
        match ServiceClient::probe() {
            Ok(hello) => return Ok(hello),
            Err(error) => last_error = error,
        }
        if attempt + 1 < attempts {
            thread::sleep(PROBE_INTERVAL);
        }
    }
    Err(last_error)
}

fn wait_for_current_service(attempts: usize) -> Result<HelloResult, String> {
    let mut last_error = "后台服务尚未响应".to_string();
    for attempt in 0..attempts.max(1) {
        match ServiceClient::probe() {
            Ok(hello) if service_is_current(&hello) => return Ok(hello),
            Ok(hello) => {
                last_error = format!(
                    "后台服务仍为旧版本 {}，期望 {}",
                    hello.service_version, EXPECTED_SERVICE_VERSION
                );
            }
            Err(error) => last_error = error,
        }
        if attempt + 1 < attempts {
            thread::sleep(PROBE_INTERVAL);
        }
    }
    Err(last_error)
}

fn service_is_current(hello: &HelloResult) -> bool {
    hello.service_version == EXPECTED_SERVICE_VERSION
}

fn current_raw_status() -> SMAppServiceStatus {
    let service = daemon_service();
    unsafe { service.status() }
}

fn daemon_service() -> objc2::rc::Retained<SMAppService> {
    let plist_name = NSString::from_str(SERVICE_PLIST_NAME);
    unsafe { SMAppService::daemonServiceWithPlistName(&plist_name) }
}

fn status_with_runtime(
    status: SMAppServiceStatus,
    hello: Option<HelloResult>,
) -> MacosServiceStatus {
    let service_version = hello.as_ref().map(|hello| hello.service_version.clone());
    let needs_repair = status == SMAppServiceStatus::Enabled
        && hello
            .as_ref()
            .is_none_or(|hello| !service_is_current(hello));
    let mut result = status_from_raw(status);
    result.service_version = service_version;
    result.needs_repair = needs_repair;
    result
}

fn status_from_raw(status: SMAppServiceStatus) -> MacosServiceStatus {
    let state = if status == SMAppServiceStatus::NotRegistered {
        MacosServiceState::NotRegistered
    } else if status == SMAppServiceStatus::Enabled {
        MacosServiceState::Enabled
    } else if status == SMAppServiceStatus::RequiresApproval {
        MacosServiceState::RequiresApproval
    } else if status == SMAppServiceStatus::NotFound {
        MacosServiceState::NotFound
    } else {
        MacosServiceState::Unknown
    };
    MacosServiceStatus {
        state,
        enabled: status == SMAppServiceStatus::Enabled,
        requires_approval: status == SMAppServiceStatus::RequiresApproval,
        expected_version: EXPECTED_SERVICE_VERSION.to_string(),
        service_version: None,
        needs_repair: false,
        blocked_by_launchd: false,
        approval_reset: false,
    }
}

fn service_error(prefix: &str, error: &NSError) -> String {
    format!("{prefix}：{}", error.localizedDescription())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privileged_bridge::BRIDGE_PROTOCOL_VERSION;

    #[test]
    fn recognizes_current_service_version() {
        let hello = HelloResult {
            protocol_version: BRIDGE_PROTOCOL_VERSION,
            service_version: EXPECTED_SERVICE_VERSION.to_string(),
        };
        assert!(service_is_current(&hello));
    }

    #[test]
    fn rejects_old_service_version() {
        let hello = HelloResult {
            protocol_version: BRIDGE_PROTOCOL_VERSION,
            service_version: "0.0.0-old".to_string(),
        };
        assert!(!service_is_current(&hello));
    }

    #[test]
    fn parses_launchd_job_state_of_constraint_blocked_service() {
        // launchctl print system/com.dnsblackhole.app.service 的实机输出（节选）
        let output = r#"system/com.dnsblackhole.app.service = {
	active count = 0
	parent bundle identifier = com.dnsblackhole.app
	parent bundle version = 0.2.8
	runs = 101
	last exit code = 78: EX_CONFIG
	job state = spawn failed
}"#;
        let job = LaunchdJob::parse(output);
        assert_eq!(job.job_state.as_deref(), Some("spawn failed"));
        assert_eq!(job.parent_version.as_deref(), Some("0.2.8"));
        assert_eq!(job.last_exit.as_deref(), Some("78: EX_CONFIG"));
        assert!(job.is_spawn_failed());
        // 旧版本记录的作业：需要注销重装刷新启动约束
        assert!(job.needs_registration_reset());
    }

    #[test]
    fn does_not_reset_while_daemon_exits_for_non_signature_reasons() {
        // daemon 能执行、只是自己退出（如旧版 IPC 目录校验失败）：退出码 1 不是启动约束问题，
        // 此时注销重装毫无帮助，只会白白毁掉用户批准
        let output = "system/com.dnsblackhole.app.service = {\n\tparent bundle version = 0.3.0\n\tlast exit code = 1\n\tjob state = exited\n}";
        let job = LaunchdJob::parse(output);
        assert!(!job.is_spawn_failed());
        assert!(!job.needs_registration_reset());
    }

    #[test]
    fn treats_running_job_as_healthy() {
        let output = "system/com.dnsblackhole.app.service = {\n\tparent bundle version = 0.2.8\n\tlast exit code = 78: EX_CONFIG\n\tjob state = running\n}";
        let job = LaunchdJob::parse(output);
        assert!(!job.is_spawn_failed());
        assert!(!job.needs_registration_reset());
    }

    #[test]
    fn approval_prompt_skipped_when_reset_preserves_running_service() {
        let ready = MacosServiceStatus {
            state: MacosServiceState::Enabled,
            enabled: true,
            requires_approval: false,
            expected_version: EXPECTED_SERVICE_VERSION.to_string(),
            service_version: Some(EXPECTED_SERVICE_VERSION.to_string()),
            needs_repair: false,
            blocked_by_launchd: false,
            approval_reset: false,
        };
        assert!(!needs_approval_prompt(&ready));

        let mut requires_approval = ready.clone();
        requires_approval.enabled = false;
        requires_approval.requires_approval = true;
        requires_approval.service_version = None;
        assert!(needs_approval_prompt(&requires_approval));

        let mut starting_or_blocked = ready;
        starting_or_blocked.service_version = None;
        assert!(needs_approval_prompt(&starting_or_blocked));
    }

    #[test]
    fn recognizes_legacy_launch_agent_plist() {
        let content = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
  <dict>
  <key>Label</key>
  <string>DnsBlackhole</string>
  <key>ProgramArguments</key>
  <array><string>/Applications/DnsBlackhole.app/Contents/MacOS/dnsblackhole</string></array>
  <key>RunAtLoad</key>
  <true/>
  </dict>
</plist>
"#;
        assert!(is_legacy_agent_plist(content));
    }

    #[test]
    fn ignores_unrelated_launch_agent_plist() {
        let content = r#"<plist version="1.0"><dict><key>Label</key>
<string>com.example.other</string>
<key>ProgramArguments</key>
<array><string>/usr/bin/other</string></array>
</dict></plist>"#;
        assert!(!is_legacy_agent_plist(content));
    }
}
