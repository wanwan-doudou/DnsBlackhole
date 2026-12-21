#[cfg(any(windows, target_os = "macos"))]
use crate::privileged_bridge;
use crate::{privileged_bridge::ServiceClient, service_core::ProtectionHealth, tray};
use std::{
    sync::mpsc::{self, RecvTimeoutError, SyncSender},
    time::Duration,
};
use tauri::{AppHandle, Emitter, Manager};

pub(super) fn read() -> Result<ProtectionHealth, String> {
    match ServiceClient::call("get_protection_health", &serde_json::json!({})) {
        Ok(h) => Ok(h),
        Err(error) => {
            let mut h = ProtectionHealth::observed();
            h.last_error = Some(error);
            #[cfg(windows)]
            {
                let service = privileged_bridge::windows_service_status()?;
                h.service_installed = service.installed;
                h.service_running = service.running;
                h.service_needs_repair = service.needs_repair || service.ready;
                h.service_version = service.service_version;
            }
            #[cfg(target_os = "macos")]
            {
                let s = privileged_bridge::macos_service_snapshot();
                h.service_installed = s.enabled || s.requires_approval;
                h.service_running = s.service_version.is_some();
                h.service_requires_approval = s.requires_approval;
                h.service_needs_repair = s.needs_repair || s.enabled;
                h.service_version = s.service_version;
            }
            #[cfg(target_os = "linux")]
            {
                if let Ok(hello) = ServiceClient::probe() {
                    h.service_running = true;
                    h.service_needs_repair = true;
                    h.service_version = Some(hello.service_version);
                }
                h.service_installed = h.service_running
                    || std::path::Path::new("/usr/lib/systemd/system/dnsblackhole.service")
                        .exists()
                    || std::path::Path::new("/etc/systemd/system/dnsblackhole.service").exists();
            }
            Ok(h)
        }
    }
}
pub(crate) fn notify(app: &AppHandle) {
    if let Some(sender) = app.try_state::<SyncSender<()>>() {
        let _ = sender.try_send(());
    }
}
pub(super) fn start(app: &AppHandle) {
    let (send, receive) = mpsc::sync_channel::<()>(1);
    app.manage(send);
    let app = app.clone();
    std::thread::spawn(move || {
        loop {
            let visible = tray::is_main_window_visible(&app);
            match read() {
                Ok(h) => {
                    if let Err(e) = tray::update_runtime_status(
                        &app,
                        h.dns_running,
                        h.protection_paused,
                        h.protection_paused_until,
                    ) {
                        eprintln!("更新托盘失败：{e}");
                    }
                    // 窗口隐藏在托盘时只刷新托盘菜单，不再向 WebView 广播事件唤醒渲染进程。
                    if visible {
                        let _ = app.emit("protection-health-changed", &h);
                    }
                }
                Err(e) => eprintln!("同步保护健康状态失败：{e}"),
            }
            let interval = if tray::is_main_window_visible(&app) {
                Duration::from_secs(15)
            } else {
                Duration::from_secs(30)
            };
            if receive.recv_timeout(interval) == Err(RecvTimeoutError::Disconnected) {
                break;
            }
        }
    });
}
pub(crate) fn action(app: &AppHandle, id: &str) {
    let app = app.clone();
    let seconds = match id {
        "pause_5m" => 300,
        "pause_30m" => 1800,
        "pause_1h" => 3600,
        "resume" => 0,
        _ => return,
    };
    tauri::async_runtime::spawn_blocking(move || {
        let method = if seconds == 0 {
            "resume_protection"
        } else {
            "pause_protection"
        };
        if let Err(e) = ServiceClient::call::<_, crate::dns::RuntimeStatus>(
            method,
            &serde_json::json!({"duration_seconds":seconds}),
        ) {
            eprintln!("托盘操作失败：{e}");
        }
        notify(&app);
    });
}
