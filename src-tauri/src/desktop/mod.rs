mod commands;
pub(crate) mod health;
mod platform;
#[cfg(test)]
mod tests;
use crate::{config::AppConfig, performance, privileged_bridge, tray};
use std::{
    io,
    time::{Duration, Instant},
};
use tauri::{Manager, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;

/// 冷启动隐藏创建主窗口的最长等待时长：防止前端异常或加载过慢时窗口永远不出现。
const INITIAL_WINDOW_REVEAL_FALLBACK: Duration = Duration::from_millis(1800);

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let application_started = Instant::now();
    #[cfg(target_os = "macos")]
    // macOS 安装包仅面向 Apple Silicon（arm64），显式指定带架构的目标名以读取 latest-darwin-aarch64.json。
    let updater = tauri_plugin_updater::Builder::new().target("darwin-aarch64");
    #[cfg(not(target_os = "macos"))]
    let updater = tauri_plugin_updater::Builder::new();

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            tray::show_main_window(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(updater.build())
        .plugin(tauri_plugin_process::init())
        .invoke_handler(tauri::generate_handler![
            commands::record_frontend_timing,
            commands::analyze_custom_rules,
            commands::export_config_file,
            commands::import_config_file,
            commands::export_diagnostic_file,
            commands::export_query_log_file,
            commands::detect_system_proxy,
            commands::get_config,
            commands::get_storage_info,
            commands::inspect_data_storage_target,
            commands::request_data_migration,
            commands::get_macos_service_status,
            commands::install_macos_service,
            commands::uninstall_macos_service,
            commands::open_macos_service_settings,
            commands::get_windows_service_status,
            commands::install_windows_service,
            commands::uninstall_windows_service,
            commands::get_windows_system_dns_status,
            commands::take_over_windows_system_dns,
            commands::restore_windows_system_dns,
            commands::replace_unmanaged_windows_system_dns,
            commands::restore_windows_system_dns_with_fallback,
            commands::get_linux_system_dns_status,
            commands::take_over_linux_system_dns,
            commands::restore_linux_system_dns,
            commands::save_config,
            commands::get_status,
            commands::get_query_logs,
            commands::apply_query_log_rule,
            commands::run_dns_diagnostic,
            commands::clear_query_logs,
            commands::clear_statistics,
            commands::clear_security_events,
            commands::prepare_filter_update,
            commands::update_filters,
            commands::get_filter_update_progress,
            commands::cancel_filter_update,
            commands::start_dns,
            commands::stop_dns,
            commands::pause_protection,
            commands::resume_protection,
            commands::set_tray_runtime_status,
            commands::set_tray_locale,
            commands::clear_dns_cache,
            commands::clear_filter_cache,
            commands::get_platform_info,
            commands::get_protection_health,
            commands::diagnose_dns,
            commands::get_client_insights,
            commands::get_preset_catalog,
            commands::get_macos_system_dns_status,
            commands::take_over_macos_system_dns,
            commands::restore_macos_system_dns,
            commands::restore_macos_system_dns_with_fallback
        ])
        .setup(move |app| {
            let setup_started = Instant::now();
            #[cfg(any(target_os = "macos", windows, target_os = "linux"))]
            {
                let started = Instant::now();
                app.handle()
                    .plugin(tauri_plugin_autostart::init(
                        MacosLauncher::LaunchAgent,
                        None,
                    ))
                    .map_err(|error| {
                        io::Error::other(format!("开机自启插件初始化失败：{error}"))
                    })?;
                performance::log("GUI 启动", "开机自启插件", started);
            }

            tray::create(app.handle())?;
            health::start(app.handle());
            let reveal_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(INITIAL_WINDOW_REVEAL_FALLBACK).await;
                tray::reveal_main_window_once(&reveal_handle);
            });
            let handle = app.handle().clone();
            tauri::async_runtime::spawn_blocking(move || {
                #[cfg(all(windows, debug_assertions))]
                if let Err(e) = platform::cleanup_legacy_debug_autostart(&handle) {
                    eprintln!("{e}");
                }
                #[cfg(target_os = "macos")]
                {
                    privileged_bridge::cleanup_legacy_launch_agent();
                    match privileged_bridge::ensure_macos_service_current() {
                        // 应用升级后 launchd 记录的启动约束失效，刚做了注销重装：
                        // macOS 26 的注销会清掉用户在系统设置里的批准，直接打开登录项页面，
                        // 避免用户只看到“需修复”却不知道去哪里重新授权。
                        Ok(status) if status.approval_reset => {
                            let _ = handle
                                .run_on_main_thread(privileged_bridge::macos_service_open_settings);
                        }
                        Ok(_) => {}
                        Err(e) => eprintln!("{e}"),
                    }
                }
                #[cfg(windows)]
                if let Err(e) = privileged_bridge::ensure_windows_service_current() {
                    eprintln!("{e}");
                }
                if let Ok(config) = privileged_bridge::ServiceClient::call::<_, AppConfig>(
                    "get_config",
                    &serde_json::json!({}),
                ) && let Err(e) =
                    platform::apply_autostart_config(&handle, config.launch_at_startup)
                {
                    eprintln!("{e}");
                }
                health::notify(&handle);
            });
            performance::log("GUI 启动", "setup 总计", setup_started);
            performance::log("GUI 启动", "进程启动至 setup 完成", application_started);
            Ok(())
        })
        .on_page_load(|webview, page| {
            if webview.label() == "main"
                && matches!(page.event(), tauri::webview::PageLoadEvent::Started)
            {
                tray::page_loading(webview.app_handle());
            }
        })
        .on_window_event(|window, event| match event {
            WindowEvent::CloseRequested { api, .. } => {
                api.prevent_close();
                let _ = window.hide();
                tray::set_main_window_visible(window.app_handle(), false);
            }
            WindowEvent::Focused(true) if window.label() == "main" => {
                tray::set_main_window_visible(window.app_handle(), true);
            }
            _ => {}
        })
        .build(tauri::generate_context!())
        .expect("error while running tauri application")
        .run(|_app, _event| {
            // macOS 关闭窗口后点击 Dock 图标应恢复主窗口
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _event {
                tray::show_main_window(_app);
            }
        });
}
