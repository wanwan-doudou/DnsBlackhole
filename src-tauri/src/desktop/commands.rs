use super::{health, platform};
#[cfg(windows)]
use crate::performance;
use crate::{
    config::{self, AppConfig},
    config_transfer,
    database::QueryLogPage,
    dns::{self, DnsDiagnosticReport, RuleAnalysis, RuntimeStatus},
    privileged_bridge::{self, ServiceClient},
    service_core::{
        FilterCacheClearResult, FilterUpdateProgressState, FilterUpdateResult,
        QueryLogRuleActionResult,
    },
    storage::{StorageInfo, StorageTargetInfo},
    tray,
};
use serde_json::{Value, json};
#[cfg(windows)]
use std::time::Instant;
use tauri::Emitter;
#[cfg(windows)]
use tauri::Manager;
async fn blocking<T: Send + 'static>(
    run: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> Result<T, String> {
    tauri::async_runtime::spawn_blocking(run)
        .await
        .map_err(|e| format!("后台任务异常：{e}"))?
}
async fn rpc<T: serde::de::DeserializeOwned + Send + 'static>(
    method: &'static str,
    params: Value,
) -> Result<T, String> {
    blocking(move || ServiceClient::call(method, &params)).await
}
#[tauri::command]
pub(super) async fn get_config() -> Result<AppConfig, String> {
    rpc("get_config", json!({})).await
}

#[tauri::command]
pub(super) async fn get_storage_info() -> Result<StorageInfo, String> {
    rpc("get_storage_info", json!({})).await
}

#[tauri::command]
pub(super) async fn clear_dns_cache() -> Result<RuntimeStatus, String> {
    rpc("clear_dns_cache", json!({})).await
}

#[tauri::command]
pub(super) async fn clear_query_logs() -> Result<RuntimeStatus, String> {
    rpc("clear_query_logs", json!({})).await
}

#[tauri::command]
pub(super) async fn clear_statistics() -> Result<RuntimeStatus, String> {
    rpc("clear_statistics", json!({})).await
}

#[tauri::command]
pub(super) async fn clear_security_events() -> Result<RuntimeStatus, String> {
    rpc("clear_security_events", json!({})).await
}

#[tauri::command]
pub(super) async fn clear_filter_cache() -> Result<FilterCacheClearResult, String> {
    rpc("clear_filter_cache", json!({})).await
}

#[tauri::command]
pub(super) async fn prepare_filter_update(task_id: String) -> Result<String, String> {
    rpc("prepare_filter_update", json!({ "task_id": task_id })).await
}

#[tauri::command]
pub(super) async fn get_filter_update_progress() -> Result<FilterUpdateProgressState, String> {
    rpc("get_filter_update_progress", json!({})).await
}

#[tauri::command]
pub(super) async fn cancel_filter_update(
    task_id: Option<String>,
    close_ticket: Option<String>,
) -> Result<FilterUpdateProgressState, String> {
    rpc(
        "cancel_filter_update",
        json!({ "task_id": task_id, "close_ticket": close_ticket }),
    )
    .await
}

#[tauri::command]
pub(super) async fn get_preset_catalog() -> Result<crate::presets::PresetCatalog, String> {
    rpc("get_preset_catalog", json!({})).await
}

#[tauri::command]
pub(super) async fn start_dns(app: tauri::AppHandle) -> Result<RuntimeStatus, String> {
    let result = rpc("start_dns", json!({})).await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn stop_dns(app: tauri::AppHandle) -> Result<RuntimeStatus, String> {
    let result = rpc("stop_dns", json!({})).await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn resume_protection(app: tauri::AppHandle) -> Result<RuntimeStatus, String> {
    let result = rpc("resume_protection", json!({})).await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn get_status(
    force: Option<bool>,
    include_log_stats: Option<bool>,
    statistics_hours: Option<u32>,
) -> Result<RuntimeStatus, String> {
    rpc("get_status",json!({"force_log_stats":force.unwrap_or(false),"include_log_stats":include_log_stats.unwrap_or(true),"statistics_hours":statistics_hours})).await
}

#[tauri::command]
pub(super) async fn pause_protection(
    app: tauri::AppHandle,
    duration_seconds: u64,
) -> Result<RuntimeStatus, String> {
    let result = rpc(
        "pause_protection",
        json!({"duration_seconds":duration_seconds}),
    )
    .await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn inspect_data_storage_target(
    target_path: String,
) -> Result<StorageTargetInfo, String> {
    rpc(
        "inspect_data_storage_target",
        json!({"target_path":target_path}),
    )
    .await
}

#[tauri::command]
pub(super) async fn request_data_migration(target_path: String) -> Result<StorageInfo, String> {
    rpc("request_data_migration", json!({"target_path":target_path})).await
}

#[tauri::command]
pub(super) async fn apply_query_log_rule(
    app: tauri::AppHandle,
    domain: String,
    action: String,
    target: Option<String>,
) -> Result<QueryLogRuleActionResult, String> {
    let result = rpc(
        "apply_query_log_rule",
        json!({"domain":domain,"action":action,"target":target}),
    )
    .await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn run_dns_diagnostic(
    domain: String,
    query_type: String,
    client_ip: Option<String>,
) -> Result<DnsDiagnosticReport, String> {
    rpc(
        "run_dns_diagnostic",
        json!({"domain":domain,"query_type":query_type,"client_ip":client_ip}),
    )
    .await
}

#[tauri::command]
pub(super) async fn get_client_insights(
    hours: Option<u64>,
    limit: Option<usize>,
) -> Result<crate::service_core::ClientInsightsResponse, String> {
    rpc("get_client_insights", json!({"hours":hours,"limit":limit})).await
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub(super) async fn get_query_logs(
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
    rpc("get_query_logs",json!({"filter":filter,"search":search,"domain":domain,"hours":hours,"source":source,"query_type":query_type,"sort":sort,"cursor":cursor,"page":page,"page_size":page_size})).await
}

#[tauri::command]
pub(super) async fn diagnose_dns(
    request: tauri::ipc::Request<'_>,
) -> Result<crate::dns::EnhancedDnsDiagnosticReport, String> {
    let tauri::ipc::InvokeBody::Json(args) = request.body() else {
        return Err("诊断请求必须是 JSON 对象".into());
    };
    rpc("diagnose_dns", args.clone()).await
}

#[tauri::command]
pub(super) async fn get_platform_info() -> Result<crate::platform::PlatformInfo, String> {
    blocking(|| {
        ServiceClient::call("get_platform_info", &json!({}))
            .or_else(|_| crate::platform::platform_info(false))
    })
    .await
}

#[tauri::command]
pub(super) async fn get_protection_health() -> Result<crate::service_core::ProtectionHealth, String>
{
    blocking(health::read).await
}

#[tauri::command]
pub(super) async fn detect_system_proxy() -> Result<Option<String>, String> {
    blocking(platform::detect_system_proxy).await
}

#[tauri::command]
pub(super) async fn get_macos_service_status()
-> Result<privileged_bridge::MacosServiceStatus, String> {
    blocking(move || {
        #[cfg(target_os = "macos")]
        {
            Ok(privileged_bridge::macos_service_snapshot())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("当前平台不支持 macOS 后台服务".into())
        }
    })
    .await
}

#[tauri::command]
pub(super) async fn install_macos_service(
    app: tauri::AppHandle,
    force: Option<bool>,
) -> Result<privileged_bridge::MacosServiceStatus, String> {
    let result = blocking(move || {
        #[cfg(target_os = "macos")]
        {
            privileged_bridge::macos_service_install(force.unwrap_or(false))
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = force;
            Err("当前平台不支持 macOS 后台服务".into())
        }
    })
    .await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn uninstall_macos_service(
    app: tauri::AppHandle,
) -> Result<privileged_bridge::MacosServiceStatus, String> {
    let result = blocking(move || {
        #[cfg(target_os = "macos")]
        {
            privileged_bridge::macos_service_uninstall()
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("当前平台不支持 macOS 后台服务".into())
        }
    })
    .await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn open_macos_service_settings() -> Result<(), String> {
    blocking(move || {
        #[cfg(target_os = "macos")]
        {
            privileged_bridge::macos_service_open_settings();
            Ok(())
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("当前平台不支持 macOS 后台服务".into())
        }
    })
    .await
}

#[tauri::command]
pub(super) async fn get_macos_system_dns_status()
-> Result<privileged_bridge::macos_system_dns::MacosSystemDnsStatus, String> {
    blocking(move || {
        #[cfg(target_os = "macos")]
        {
            ServiceClient::call("get_macos_system_dns_status", &json!({}))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(privileged_bridge::macos_system_dns::MacosSystemDnsStatus {
                message: "当前平台不支持 macOS 系统 DNS 管理".into(),
                ..Default::default()
            })
        }
    })
    .await
}

#[tauri::command]
pub(super) async fn take_over_macos_system_dns(
    app: tauri::AppHandle,
) -> Result<privileged_bridge::macos_system_dns::MacosSystemDnsStatus, String> {
    let result = blocking(move || {
        #[cfg(target_os = "macos")]
        {
            ServiceClient::call("take_over_macos_system_dns", &json!({}))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("当前平台不支持 macOS 系统 DNS 管理".into())
        }
    })
    .await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn restore_macos_system_dns(
    app: tauri::AppHandle,
) -> Result<privileged_bridge::macos_system_dns::MacosSystemDnsStatus, String> {
    let result = blocking(move || {
        #[cfg(target_os = "macos")]
        {
            ServiceClient::call("restore_macos_system_dns", &json!({}))
        }
        #[cfg(not(target_os = "macos"))]
        {
            Err("当前平台不支持 macOS 系统 DNS 管理".into())
        }
    })
    .await;
    health::notify(&app);
    result
}

#[tauri::command]
pub(super) async fn restore_macos_system_dns_with_fallback(
    app: tauri::AppHandle,
    preset: String,
    ipv4_servers: Vec<String>,
    ipv6_servers: Vec<String>,
) -> Result<privileged_bridge::macos_system_dns::MacosSystemDnsStatus, String> {
    let result = blocking(move || {
        #[cfg(target_os = "macos")]
        {
            ServiceClient::call(
                "restore_macos_system_dns_with_fallback",
                &json!({"preset":preset,"ipv4Servers":ipv4_servers,"ipv6Servers":ipv6_servers}),
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (preset, ipv4_servers, ipv6_servers);
            Err("当前平台不支持 macOS 系统 DNS 管理".into())
        }
    })
    .await;
    health::notify(&app);
    result
}

fn apply_autostart_from_config(
    handle: &tauri::AppHandle,
    config: &config::ConfigFields,
) -> Result<Option<bool>, String> {
    if let Some(v) = config.get("launch_at_startup") {
        let previous = platform::read_autostart_config(handle)?;
        platform::apply_autostart_config(handle, v.as_bool().ok_or("开机自启设置必须是布尔值")?)?;
        Ok(previous)
    } else {
        Ok(None)
    }
}

fn rollback_autostart_if_needed(
    handle: &tauri::AppHandle,
    previous: Option<bool>,
    error: String,
) -> String {
    if let Some(old) = previous
        && let Err(rollback) = platform::apply_autostart_config(handle, old)
    {
        return format!("{error}；恢复开机自启设置失败：{rollback}");
    }
    error
}

#[tauri::command]
pub(super) async fn save_config(
    app: tauri::AppHandle,
    config: config::ConfigFields,
) -> Result<RuntimeStatus, String> {
    let handle = app.clone();
    let result = blocking(move || {
        config::submitted_version(&config)?;
        let previous = apply_autostart_from_config(&handle, &config)?;
        ServiceClient::call("save_config", &json!({"config": config}))
            .map_err(|error| rollback_autostart_if_needed(&handle, previous, error))
    })
    .await;
    health::notify(&app);
    result
}

fn reconcile_filter_autostart(
    result: Result<FilterUpdateResult, String>,
    previous: Option<bool>,
    authoritative: impl FnOnce() -> Result<bool, String>,
    apply: impl FnOnce(bool) -> Result<(), String>,
) -> Result<FilterUpdateResult, String> {
    if let Some(previous) = previous
        && !result.as_ref().is_ok_and(|r| r.config_committed)
        && let Err(error) = apply(authoritative().unwrap_or(previous))
    {
        let cause = match result {
            Ok(value) => value.message,
            Err(cause) => cause,
        };
        return Err(format!("{cause}；恢复开机自启设置失败：{error}"));
    }
    result
}

#[test]
fn filter_autostart_respects_commit_result_and_falls_back_to_previous() {
    let uncommitted = FilterUpdateResult {
        task_id: Some("cancelled".into()),
        config_committed: false,
        status: dns::empty_status(
            &AppConfig::default(),
            false,
            None,
            Default::default(),
            Default::default(),
            None,
        ),
        updated: 0,
        failed: 0,
        cancelled: 0,
        message: String::new(),
    };
    for (read, expected) in [(Ok(true), true), (Err("断连".into()), false)] {
        let mut applied = None;
        let result = reconcile_filter_autostart(
            Ok(uncommitted.clone()),
            Some(false),
            || read,
            |v| {
                applied = Some(v);
                Ok(())
            },
        )
        .unwrap();
        assert!(!result.config_committed);
        assert_eq!(applied, Some(expected));
    }
    let committed = FilterUpdateResult {
        config_committed: true,
        ..uncommitted
    };
    reconcile_filter_autostart(
        Ok(committed),
        Some(false),
        || unreachable!(),
        |_| unreachable!(),
    )
    .unwrap();
}

#[tauri::command]
pub(super) async fn update_filters(
    app: tauri::AppHandle,
    config: config::ConfigFields,
    filter_ids: Option<Vec<String>>,
    task_id: Option<String>,
    ticket: Option<String>,
) -> Result<FilterUpdateResult, String> {
    let handle = app.clone();
    let result = blocking(move || {
        config::submitted_version(&config)?;
        // 与 save_config 保持一致：手动清单更新提交完整配置时同步应用开机自启。
        let previous = apply_autostart_from_config(&handle, &config)?;
        let result = ServiceClient::call::<_, FilterUpdateResult>(
            "update_filters",
            &json!({"config": config, "filter_ids": filter_ids, "task_id": task_id, "ticket": ticket}),
        );
        // 预取消也会正常返回。只有服务确认提交，才可保留先行应用的自启设置。
        reconcile_filter_autostart(result, previous, || {
            ServiceClient::call::<_, AppConfig>("get_config", &json!({}))
                .map(|cfg| cfg.launch_at_startup)
        }, |enabled| platform::apply_autostart_config(&handle, enabled))
    })
    .await?;
    health::notify(&app);
    // 用于通知监听器的附加读取失败绝不能把已提交成功的更新结果覆写成错误。
    if result.config_committed
        && let Ok(latest) = rpc::<AppConfig>("get_config", json!({})).await
    {
        let _ = app.emit("filters-updated", &latest.filters);
    }
    Ok(result)
}

#[tauri::command]
pub(super) async fn set_tray_locale(app: tauri::AppHandle, locale: String) -> Result<(), String> {
    blocking(move || tray::set_locale(&app, &locale).map_err(|e| e.to_string())).await
}

#[tauri::command]
pub(super) async fn set_tray_runtime_status(
    app: tauri::AppHandle,
    running: bool,
    protection_paused: bool,
    paused_until: Option<u64>,
) -> Result<(), String> {
    let _ = (running, protection_paused, paused_until);
    health::notify(&app);
    Ok(())
}

#[tauri::command]
pub(super) async fn export_config_file(path: String, config: AppConfig) -> Result<(), String> {
    config_transfer::export_config_file(path, config).await
}

#[tauri::command]
pub(super) async fn import_config_file(path: String) -> Result<AppConfig, String> {
    config_transfer::import_config_file(path).await
}

#[tauri::command]
pub(super) async fn export_diagnostic_file(
    path: String,
    config: AppConfig,
    status: Option<RuntimeStatus>,
) -> Result<(), String> {
    config_transfer::export_diagnostic_file(path, config, status).await
}

#[tauri::command]
pub(super) async fn export_query_log_file(path: String, content: String) -> Result<(), String> {
    config_transfer::export_query_log_file(path, content).await
}

#[tauri::command]
pub(super) async fn record_frontend_timing(
    module: String,
    duration_ms: f64,
    since_start_ms: f64,
    detail: Option<String>,
) -> Result<(), String> {
    tauri::async_runtime::spawn_blocking(move || {
        let detail = detail
            .filter(|value| !value.is_empty())
            .map(|value| format!("，{value}"))
            .unwrap_or_default();
        eprintln!("[加载耗时][前端 +{since_start_ms:.1} ms] {module}：{duration_ms:.1} ms{detail}");
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub(super) async fn analyze_custom_rules(rules: String) -> Result<RuleAnalysis, String> {
    tauri::async_runtime::spawn_blocking(move || dns::analyze_rules(&rules))
        .await
        .map_err(|error| format!("分析自定义规则任务异常：{error}"))
}
#[cfg(windows)]
fn serialize_windows_service_status(
    status: privileged_bridge::WindowsServiceStatus,
) -> Result<serde_json::Value, String> {
    serde_json::to_value(status)
        .map_err(|error| format!("序列化 Windows DNS 服务状态失败：{error}"))
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn get_windows_service_status() -> Result<serde_json::Value, String> {
    let started = Instant::now();
    let result = tauri::async_runtime::spawn_blocking(|| {
        serialize_windows_service_status(privileged_bridge::windows_service_status()?)
    })
    .await
    .map_err(|error| format!("读取 Windows 后台服务状态任务异常：{error}"))?;
    performance::log("GUI 命令", "get_windows_service_status", started);
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn get_windows_service_status() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows DNS 后台服务".to_string())
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn install_windows_service(
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let legacy_default_dir = app.path().app_config_dir().ok();
    let result = tauri::async_runtime::spawn_blocking(move || {
        serialize_windows_service_status(privileged_bridge::install_windows_service(
            legacy_default_dir.as_deref(),
        )?)
    })
    .await
    .map_err(|error| format!("安装 Windows 后台服务任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn install_windows_service(
    _app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows DNS 后台服务".to_string())
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn uninstall_windows_service(
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(|| {
        serialize_windows_service_status(privileged_bridge::uninstall_windows_service()?)
    })
    .await
    .map_err(|error| format!("卸载 Windows 后台服务任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn uninstall_windows_service() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows DNS 后台服务".to_string())
}

#[cfg(windows)]
fn call_windows_system_dns(method: &'static str) -> Result<serde_json::Value, String> {
    let status: privileged_bridge::WindowsSystemDnsStatus =
        privileged_bridge::ServiceClient::call(method, &serde_json::json!({}))?;
    serde_json::to_value(status)
        .map_err(|error| format!("序列化 Windows 系统 DNS 状态失败：{error}"))
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn get_windows_system_dns_status() -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(|| {
        call_windows_system_dns("get_windows_system_dns_status")
    })
    .await
    .map_err(|error| format!("读取 Windows 系统 DNS 状态任务异常：{error}"))?
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn get_windows_system_dns_status() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows 系统 DNS 管理".to_string())
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn take_over_windows_system_dns(
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(|| {
        call_windows_system_dns("take_over_windows_system_dns")
    })
    .await
    .map_err(|error| format!("接管 Windows 系统 DNS 任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn take_over_windows_system_dns() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows 系统 DNS 管理".to_string())
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn restore_windows_system_dns(
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(|| {
        call_windows_system_dns("restore_windows_system_dns")
    })
    .await
    .map_err(|error| format!("恢复 Windows 系统 DNS 任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn restore_windows_system_dns() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows 系统 DNS 管理".to_string())
}

#[cfg(target_os = "linux")]
fn call_linux_system_dns(method: &'static str) -> Result<serde_json::Value, String> {
    // Linux 桌面 GUI 不自己改系统 DNS，全部交给 root 服务的同一套事务与串行锁。
    privileged_bridge::ServiceClient::call(method, &serde_json::json!({}))
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub(super) async fn get_linux_system_dns_status() -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(|| call_linux_system_dns("get_linux_system_dns_status"))
        .await
        .map_err(|error| format!("读取 Linux 系统 DNS 状态任务异常：{error}"))?
}

#[cfg(not(target_os = "linux"))]
#[tauri::command]
pub(super) async fn get_linux_system_dns_status() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Linux 系统 DNS 管理".to_string())
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub(super) async fn take_over_linux_system_dns(
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(|| {
        call_linux_system_dns("take_over_linux_system_dns")
    })
    .await
    .map_err(|error| format!("接管 Linux 系统 DNS 任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(target_os = "linux"))]
#[tauri::command]
pub(super) async fn take_over_linux_system_dns() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Linux 系统 DNS 管理".to_string())
}

#[cfg(target_os = "linux")]
#[tauri::command]
pub(super) async fn restore_linux_system_dns(
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let result =
        tauri::async_runtime::spawn_blocking(|| call_linux_system_dns("restore_linux_system_dns"))
            .await
            .map_err(|error| format!("恢复 Linux 系统 DNS 任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(target_os = "linux"))]
#[tauri::command]
pub(super) async fn restore_linux_system_dns() -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Linux 系统 DNS 管理".to_string())
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn replace_unmanaged_windows_system_dns(
    app: tauri::AppHandle,
    preset: String,
    ipv4_servers: Vec<String>,
    ipv6_servers: Vec<String>,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        let status: privileged_bridge::WindowsSystemDnsStatus =
            privileged_bridge::ServiceClient::call(
                "replace_unmanaged_windows_system_dns",
                &serde_json::json!({
                    "preset": preset,
                    "ipv4Servers": ipv4_servers,
                    "ipv6Servers": ipv6_servers,
                }),
            )?;
        serde_json::to_value(status)
            .map_err(|error| format!("序列化 Windows 系统 DNS 状态失败：{error}"))
    })
    .await
    .map_err(|error| format!("解除 Windows 本机 DNS 任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn replace_unmanaged_windows_system_dns(
    _preset: String,
    _ipv4_servers: Vec<String>,
    _ipv6_servers: Vec<String>,
) -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows 系统 DNS 管理".to_string())
}

#[cfg(windows)]
#[tauri::command]
pub(super) async fn restore_windows_system_dns_with_fallback(
    app: tauri::AppHandle,
    preset: String,
    ipv4_servers: Vec<String>,
    ipv6_servers: Vec<String>,
) -> Result<serde_json::Value, String> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        let status: privileged_bridge::WindowsSystemDnsStatus =
            privileged_bridge::ServiceClient::call(
                "restore_windows_system_dns_with_fallback",
                &serde_json::json!({
                    "preset": preset,
                    "ipv4Servers": ipv4_servers,
                    "ipv6Servers": ipv6_servers,
                }),
            )?;
        serde_json::to_value(status)
            .map_err(|error| format!("序列化 Windows 系统 DNS 状态失败：{error}"))
    })
    .await
    .map_err(|error| format!("设置 Windows 外部 DNS 任务异常：{error}"))?;
    health::notify(&app);
    result
}

#[cfg(not(windows))]
#[tauri::command]
pub(super) async fn restore_windows_system_dns_with_fallback(
    _preset: String,
    _ipv4_servers: Vec<String>,
    _ipv6_servers: Vec<String>,
) -> Result<serde_json::Value, String> {
    Err("当前平台不支持 Windows 系统 DNS 管理".to_string())
}
