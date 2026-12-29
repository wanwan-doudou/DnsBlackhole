use std::{
    io::{Read, Write},
    path::PathBuf,
    sync::Arc,
    time::Instant,
};

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
use std::path::Path;

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;

#[cfg(unix)]
use crate::service_core::spawn_initial_runtime;
#[cfg(target_os = "linux")]
use crate::{config::AppConfig, config_transfer};
use crate::{
    database::Database,
    service_core::{
        AppState, apply_query_log_rule_blocking, clear_dns_cache_blocking,
        clear_filter_cache_blocking, clear_query_logs_blocking, clear_security_events_blocking,
        clear_statistics_blocking, pause_protection_blocking, query_logs_blocking,
        resume_protection_blocking, run_dns_diagnostic_blocking, save_config_blocking,
        spawn_database_maintenance, spawn_filter_auto_update, spawn_runtime_watchdog,
        start_dns_blocking, stop_dns_blocking, update_filters_blocking_with_ticket,
    },
    storage,
};

#[cfg(target_os = "linux")]
use super::linux_system_dns;
#[cfg(windows)]
use super::windows_system_dns;
use super::{
    BRIDGE_PROTOCOL_VERSION, HelloParams, HelloResult, RpcRequest, RpcResponse, read_message,
    write_message,
};

#[derive(Debug, Deserialize)]
struct StatusParams {
    #[serde(default)]
    force_log_stats: bool,
    #[serde(default = "default_true")]
    include_log_stats: bool,
    #[serde(default)]
    statistics_hours: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct QueryLogsParams {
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
}

#[derive(Debug, Deserialize)]
struct ConfigParams {
    config: crate::config::ConfigFields,
}

#[derive(Debug, Deserialize)]
struct PrepareFilterUpdateParams {
    task_id: String,
}

#[derive(Debug, Deserialize)]
struct UpdateFiltersParams {
    config: crate::config::ConfigFields,
    /// 为空表示更新全部启用的清单，兼容旧版调用方。
    #[serde(default)]
    filter_ids: Option<Vec<String>>,
    /// 客户端生成的任务 ID，用于按任务归属取消与确认最终提交状态。
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    ticket: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct CancelFilterUpdateParams {
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    close_ticket: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PauseProtectionParams {
    duration_seconds: u64,
}

#[derive(Debug, Deserialize)]
struct QueryLogRuleParams {
    domain: String,
    action: String,
    target: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DnsDiagnosticParams {
    domain: String,
    query_type: String,
    #[serde(default)]
    client_ip: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AnalyzeRulesParams {
    rules: String,
}

#[cfg(any(target_os = "macos", windows))]
#[derive(Debug, Deserialize)]
struct MigrationParams {
    target_path: String,
}

#[cfg(all(feature = "web-admin", target_os = "linux"))]
#[derive(Debug, Deserialize)]
struct WebAuthPasswordParams {
    password: String,
}

pub(crate) fn initialize_state(
    default_dir: PathBuf,
    #[cfg(target_os = "linux")] bootstrap_config: Option<&Path>,
) -> Result<Arc<AppState>, String> {
    let total_started = Instant::now();
    let storage_started = Instant::now();
    let bootstrap = storage::initialize_at(default_dir)?;
    crate::performance::log_service("服务启动", "存储目录初始化", storage_started);
    #[cfg(target_os = "linux")]
    let database_existed = storage::database_path(&bootstrap.data_dir).exists();
    #[cfg(target_os = "linux")]
    let bootstrap_config = prepare_linux_bootstrap_config(bootstrap_config, database_existed)?;
    let database_started = Instant::now();
    let database = Arc::new(Database::open(&bootstrap.data_dir)?);
    crate::performance::log_service("服务启动", "数据库打开与结构检查", database_started);
    let config_started = Instant::now();
    #[cfg(target_os = "linux")]
    let config = if let Some((config, path)) = bootstrap_config {
        database.save_config(&config)?;
        eprintln!("已应用首次引导配置：{}", path.display());
        config
    } else {
        database.load_or_default_config()?
    };
    #[cfg(not(target_os = "linux"))]
    let config = database.load_or_default_config()?;
    crate::performance::log_service("服务启动", "配置读取", config_started);
    let cleanup_started = Instant::now();
    storage::finish_pending_cleanup(&bootstrap.default_dir, &bootstrap.data_dir)?;
    crate::performance::log_service("服务启动", "迁移残留清理", cleanup_started);
    let state = Arc::new(AppState::new(
        config,
        database,
        bootstrap.default_dir,
        bootstrap.data_dir,
    ));
    if let Some(error) = bootstrap.migration_error {
        state.set_error(Some(error));
    }
    crate::performance::log_service("服务启动", "状态初始化总计", total_started);
    Ok(state)
}

#[cfg(target_os = "linux")]
fn prepare_linux_bootstrap_config(
    bootstrap_config: Option<&Path>,
    database_existed: bool,
) -> Result<Option<(AppConfig, PathBuf)>, String> {
    if let Some(path) = bootstrap_config {
        if database_existed {
            eprintln!("已存在数据库，忽略首次引导配置：{}", path.display());
        } else {
            let config = config_transfer::read_imported_config_file(path)
                .map_err(|error| format!("读取首次引导配置失败（{}）：{error}", path.display()))?;
            return Ok(Some((config, path.to_path_buf())));
        }
    }
    Ok(None)
}

#[cfg(unix)]
pub(crate) fn start_background_tasks(state: &Arc<AppState>) {
    spawn_initial_runtime(Arc::clone(state));
    start_maintenance_tasks(state);
}

pub(crate) fn start_maintenance_tasks(state: &Arc<AppState>) {
    spawn_database_maintenance(Arc::clone(state));
    spawn_runtime_watchdog(Arc::clone(state));
    spawn_filter_auto_update(Arc::clone(state), |_| {});
}

#[cfg(windows)]
pub(crate) fn handle_client<S>(mut stream: S, state: Arc<AppState>) -> Result<bool, String>
where
    S: Read + Write,
{
    let handshake_complete = match perform_handshake(&mut stream) {
        Ok(complete) => complete,
        Err(error) if connection_closed(&error) => return Ok(false),
        Err(error) => return Err(error),
    };
    if !handshake_complete {
        return Ok(false);
    }
    handle_requests(stream, state)
}

pub(crate) fn handle_requests<S>(mut stream: S, state: Arc<AppState>) -> Result<bool, String>
where
    S: Read + Write,
{
    loop {
        let request: RpcRequest = match read_message(&mut stream) {
            Ok(request) => request,
            Err(error) if connection_closed(&error) => return Ok(false),
            Err(error) => return Err(error),
        };
        #[cfg(target_os = "macos")]
        if request.method == "begin_macos_service_uninstall" {
            // 独立连接持有运行锁直至 GUI 完成注销。断线或 socket 超时都会释放锁。
            let _guard = state
                .runtime_update_lock
                .lock()
                .map_err(|_| "系统 DNS 操作锁已损坏")?;
            if let Err(error) =
                super::macos_system_dns::restore_for_uninstall(&state.default_data_dir)
            {
                write_error(&mut stream, request.id, error)?;
            } else {
                write_result(&mut stream, request.id, &true)?;
                match stream.read(&mut [0u8; 1]) {
                    Ok(0) => (),
                    Ok(_) => return Err("卸载保护连接收到意外数据".into()),
                    Err(e) => return Err(format!("卸载保护连接已关闭：{e}")),
                }
            }
            return Ok(false);
        }
        match dispatch_request(&state, &request.method, request.params) {
            Ok((result, should_restart)) => {
                write_response(
                    &mut stream,
                    RpcResponse {
                        id: request.id,
                        result: Some(result),
                        error: None,
                    },
                )?;
                if should_restart {
                    return Ok(true);
                }
            }
            Err(error) => write_error(&mut stream, request.id, error)?,
        }
    }
}

pub(crate) fn perform_handshake<S>(stream: &mut S) -> Result<bool, String>
where
    S: Read + Write,
{
    let request: RpcRequest = read_message(stream)?;
    if request.method != "hello" {
        return Err("客户端未执行 IPC 握手".to_string());
    }
    let hello: HelloParams = parse_params(request.params)?;
    if hello.protocol_version != BRIDGE_PROTOCOL_VERSION {
        write_error(
            stream,
            request.id,
            format!(
                "客户端 IPC 协议版本不兼容：服务 {}，客户端 {}",
                BRIDGE_PROTOCOL_VERSION, hello.protocol_version
            ),
        )?;
        return Ok(false);
    }
    write_result(
        stream,
        request.id,
        &HelloResult {
            protocol_version: BRIDGE_PROTOCOL_VERSION,
            service_version: env!("CARGO_PKG_VERSION").to_string(),
        },
    )?;
    Ok(true)
}

pub(crate) fn dispatch_request(
    state: &Arc<AppState>,
    method: &str,
    params: Value,
) -> Result<(Value, bool), String> {
    let result = match method {
        #[cfg(target_os = "macos")]
        "get_macos_system_dns_status"
        | "take_over_macos_system_dns"
        | "restore_macos_system_dns"
        | "restore_macos_system_dns_with_fallback" => {
            let _runtime = state
                .runtime_update_lock
                .lock()
                .map_err(|_| "系统 DNS 操作锁已损坏")?;
            if method == "take_over_macos_system_dns" {
                validate_system_dns_takeover(state)?;
            }
            let fallback = if method == "restore_macos_system_dns_with_fallback" {
                Some(parse_params(params)?)
            } else {
                None
            };
            to_value(super::macos_system_dns::operate(
                &state.default_data_dir,
                method,
                fallback.as_ref(),
            )?)?
        }
        #[cfg(not(target_os = "macos"))]
        "get_macos_system_dns_status" => to_value(super::macos_system_dns::MacosSystemDnsStatus {
            message: "当前平台不支持 macOS 系统 DNS 管理".into(),
            ..Default::default()
        })?,
        #[cfg(not(target_os = "macos"))]
        "take_over_macos_system_dns"
        | "restore_macos_system_dns"
        | "restore_macos_system_dns_with_fallback" => {
            return Err("当前平台不支持 macOS 系统 DNS 管理".into());
        }
        "get_platform_info" => to_value(crate::platform::platform_info(false)?)?,
        "get_preset_catalog" => to_value(crate::presets::catalog())?,
        "get_protection_health" => to_value(crate::service_core::protection_health(state)?)?,
        "get_client_insights" => to_value(crate::service_core::client_insights(
            state,
            parse_params(params)?,
        )?)?,
        "diagnose_dns" => to_value(crate::service_core::diagnose_dns(
            state,
            parse_params(params)?,
        )?)?,
        "ping" => Value::Null,
        "analyze_custom_rules" => {
            let params: AnalyzeRulesParams = parse_params(params)?;
            to_value(crate::dns::analyze_rules(&params.rules))?
        }
        "get_config" => to_value(state.committed_config()?)?,
        "get_storage_info" => to_value(storage::storage_info(
            &state.default_data_dir,
            &state.data_dir,
        )?)?,
        #[cfg(any(target_os = "macos", windows))]
        "inspect_data_storage_target" => {
            let params: MigrationParams = parse_params(params)?;
            let target_path = Path::new(params.target_path.trim());
            if target_path.as_os_str().is_empty() {
                return Err("请选择数据存储目录".to_string());
            }
            to_value(storage::inspect_storage_target(
                &state.data_dir,
                target_path,
            )?)?
        }
        #[cfg(any(target_os = "macos", windows))]
        "request_data_migration" => {
            let params: MigrationParams = parse_params(params)?;
            let target_path = Path::new(params.target_path.trim());
            if target_path.as_os_str().is_empty() {
                return Err("请选择新的数据存储目录".to_string());
            }
            let info = storage::request_storage_change(
                &state.default_data_dir,
                &state.data_dir,
                target_path,
            )?;
            let should_restart = info.pending_path.is_some();
            return Ok((to_value(info)?, should_restart));
        }
        "save_config" => {
            let params: ConfigParams = parse_params(params)?;
            to_value(save_config_blocking(Arc::clone(state), params.config)?)?
        }
        "get_status" => {
            let params: StatusParams = parse_params(params)?;
            to_value(state.status_with_log_stats_window(
                params.force_log_stats,
                params.include_log_stats,
                params.statistics_hours,
            ))?
        }
        "get_query_logs" => {
            let params: QueryLogsParams = parse_params(params)?;
            to_value(query_logs_blocking(
                Arc::clone(state),
                params.filter,
                params.search,
                params.domain,
                params.hours,
                params.source,
                params.query_type,
                params.sort,
                params.cursor,
                params.page,
                params.page_size,
            )?)?
        }
        "apply_query_log_rule" => {
            let params: QueryLogRuleParams = parse_params(params)?;
            to_value(apply_query_log_rule_blocking(
                Arc::clone(state),
                params.domain,
                params.action,
                params.target,
            )?)?
        }
        "run_dns_diagnostic" => {
            let params: DnsDiagnosticParams = parse_params(params)?;
            to_value(run_dns_diagnostic_blocking(
                state,
                params.domain,
                params.query_type,
                params.client_ip,
            )?)?
        }
        "clear_query_logs" => to_value(clear_query_logs_blocking(state)?)?,
        "clear_statistics" => to_value(clear_statistics_blocking(state)?)?,
        "clear_security_events" => to_value(clear_security_events_blocking(state)?)?,
        "prepare_filter_update" => {
            let params: PrepareFilterUpdateParams = parse_params(params)?;
            to_value(state.prepare_filter_update(params.task_id)?)?
        }
        "update_filters" => {
            let params: UpdateFiltersParams = parse_params(params)?;
            to_value(update_filters_blocking_with_ticket(
                Arc::clone(state),
                params.config,
                params.filter_ids,
                params.task_id,
                params.ticket,
            )?)?
        }
        "get_filter_update_progress" => to_value(state.filter_update_progress()?)?,
        "cancel_filter_update" => {
            let params: CancelFilterUpdateParams = if params.is_null() {
                CancelFilterUpdateParams::default()
            } else {
                parse_params(params)?
            };
            if let Some(ticket) = params.close_ticket {
                let id = params.task_id.as_deref().ok_or("缺少过滤清单更新任务 ID")?;
                to_value(state.close_filter_update_ticket(id, &ticket)?)?
            } else {
                to_value(state.request_filter_update_cancel(params.task_id.as_deref())?)?
            }
        }
        "start_dns" => to_value(start_dns_blocking(Arc::clone(state))?)?,
        "pause_protection" => {
            let params: PauseProtectionParams = parse_params(params)?;
            to_value(pause_protection_blocking(state, params.duration_seconds)?)?
        }
        "resume_protection" => to_value(resume_protection_blocking(state)?)?,
        "stop_dns" => to_value(stop_dns_blocking(Arc::clone(state))?)?,
        "clear_dns_cache" => to_value(clear_dns_cache_blocking(state)?)?,
        "clear_filter_cache" => to_value(clear_filter_cache_blocking(Arc::clone(state))?)?,
        #[cfg(windows)]
        "get_windows_system_dns_status" => to_value(windows_system_dns::system_dns_status(
            &state.default_data_dir,
        )?)?,
        #[cfg(windows)]
        "take_over_windows_system_dns" => {
            let _runtime = state
                .runtime_update_lock
                .lock()
                .map_err(|_| "DNS 运行状态更新任务异常".to_string())?;
            validate_system_dns_takeover(state)?;
            to_value(windows_system_dns::take_over_system_dns(
                &state.default_data_dir,
            )?)?
        }
        #[cfg(windows)]
        "restore_windows_system_dns" => to_value(windows_system_dns::restore_system_dns(
            &state.default_data_dir,
        )?)?,
        #[cfg(windows)]
        "replace_unmanaged_windows_system_dns" => {
            let params: windows_system_dns::WindowsSystemDnsFallbackParams = parse_params(params)?;
            to_value(windows_system_dns::replace_unmanaged_local_dns(
                &state.default_data_dir,
                &params,
            )?)?
        }
        #[cfg(windows)]
        "restore_windows_system_dns_with_fallback" => {
            let params: windows_system_dns::WindowsSystemDnsFallbackParams = parse_params(params)?;
            to_value(windows_system_dns::restore_system_dns_with_fallback(
                &state.default_data_dir,
                &params,
            )?)?
        }
        #[cfg(target_os = "linux")]
        "get_linux_system_dns_status" => to_value(linux_system_dns::system_dns_status(
            &state.default_data_dir,
        )?)?,
        #[cfg(target_os = "linux")]
        "take_over_linux_system_dns" => {
            to_value(linux_system_dns::take_over_system_dns(Arc::clone(state))?)?
        }
        #[cfg(target_os = "linux")]
        "restore_linux_system_dns" => to_value(linux_system_dns::restore_system_dns(
            Arc::clone(state),
            false,
        )?)?,
        // Web 管理密码只走本机 RPC 改：这条通道靠文件系统权限与调用方身份校验，
        // 不叠加密码，也正好当作忘记密码时的恢复路径。
        #[cfg(all(feature = "web-admin", target_os = "linux"))]
        "web_auth_status" => {
            to_value(crate::web_auth::status(state).map_err(|failure| failure.message())?)?
        }
        #[cfg(all(feature = "web-admin", target_os = "linux"))]
        "web_auth_set_password" => {
            let params: WebAuthPasswordParams = parse_params(params)?;
            crate::web_auth::set_password_locally(
                state,
                &params.password,
                crate::web_auth::PasswordOrigin::LocalCli,
            )
            .map_err(|failure| failure.message())?;
            to_value(crate::web_auth::status(state).map_err(|failure| failure.message())?)?
        }
        #[cfg(all(feature = "web-admin", target_os = "linux"))]
        "web_auth_reset" => {
            let cleared =
                crate::web_auth::reset_password(state).map_err(|failure| failure.message())?;
            serde_json::json!({ "cleared": cleared })
        }
        "restart_service" => return Ok((Value::Null, true)),
        _ => return Err(format!("未知的后台服务方法：{method}")),
    };
    Ok((result, false))
}

#[cfg(any(windows, target_os = "macos"))]
fn validate_system_dns_takeover(state: &AppState) -> Result<(), String> {
    let config = state.current_config()?;
    if !config.enabled || !state.status(false).running {
        return Err("请先启动 DnsBlackhole DNS 服务，再接管系统 DNS".to_string());
    }
    super::validate_system_dns_config(&config)
}

fn parse_params<T: DeserializeOwned>(params: Value) -> Result<T, String> {
    serde_json::from_value(params).map_err(|error| format!("后台服务请求参数无效：{error}"))
}

fn to_value<T: Serialize>(result: T) -> Result<Value, String> {
    serde_json::to_value(result).map_err(|error| format!("序列化后台服务响应失败：{error}"))
}

pub(crate) fn write_result<S, T>(stream: &mut S, id: u64, result: &T) -> Result<(), String>
where
    S: Write,
    T: Serialize,
{
    write_response(
        stream,
        RpcResponse {
            id,
            result: Some(to_value(result)?),
            error: None,
        },
    )
}

fn write_error<S>(stream: &mut S, id: u64, error: String) -> Result<(), String>
where
    S: Write,
{
    write_response(
        stream,
        RpcResponse {
            id,
            result: None,
            error: Some(error),
        },
    )
}

fn write_response<S>(stream: &mut S, response: RpcResponse) -> Result<(), String>
where
    S: Write,
{
    write_message(stream, &response)
}

fn connection_closed(error: &str) -> bool {
    error.contains("UnexpectedEof")
        || error.contains("failed to fill whole buffer")
        || error.contains("管道已结束")
        || error.contains("broken pipe")
}

fn default_true() -> bool {
    true
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::{fs, time::SystemTime};

    fn temporary_config_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "dnsblackhole-bootstrap-{name}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("系统时间应有效")
                .as_nanos()
        ))
    }

    #[test]
    fn loads_bootstrap_config_only_without_existing_database() {
        let path = temporary_config_path("new");
        let expected = AppConfig {
            blacklist: "||bootstrap-test.invalid^".to_string(),
            ..AppConfig::default()
        };
        fs::write(
            &path,
            serde_json::to_vec(&expected).expect("配置应可序列化"),
        )
        .expect("应能写入引导配置");

        let (actual, actual_path) = prepare_linux_bootstrap_config(Some(&path), false)
            .expect("新数据目录应读取引导配置")
            .expect("应返回引导配置");
        assert_eq!(actual.blacklist, expected.blacklist);
        assert_eq!(actual_path, path);

        fs::remove_file(path).expect("应能清理引导配置");
    }

    #[test]
    fn existing_database_ignores_even_unreadable_bootstrap_path() {
        let missing = temporary_config_path("missing");
        let selected = prepare_linux_bootstrap_config(Some(&missing), true)
            .expect("已有数据库时不应读取引导文件");
        assert!(selected.is_none());
    }
}

#[cfg(test)]
mod protocol_tests {
    use super::*;
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::time::Duration;

    #[test]
    fn filter_update_ticket_cannot_be_replayed_after_close_or_restart() {
        use crate::config::AppConfig;
        use serde_json::json;
        let dir = tempfile::tempdir().unwrap();
        let make_state = || {
            Arc::new(AppState::new(
                AppConfig {
                    enabled: false,
                    ..Default::default()
                },
                Arc::new(Database::open_in_memory().unwrap()),
                dir.path().into(),
                dir.path().into(),
            ))
        };
        let state = make_state();
        let ticket = dispatch_request(&state, "prepare_filter_update", json!({"task_id":"late"}))
            .unwrap()
            .0;
        let update = json!({
            "task_id":"late", "ticket":ticket, "filter_ids":[],
            "config":{"enabled":false,"listen_port":5432}
        });
        assert!(dispatch_request(&make_state(), "update_filters", update.clone()).is_err());
        let closed = dispatch_request(
            &state,
            "cancel_filter_update",
            json!({"task_id":"late", "close_ticket":ticket}),
        )
        .unwrap()
        .0;
        assert_eq!(closed["closed_task_id"], "late");
        assert!(dispatch_request(&state, "update_filters", update).is_err());
        assert_ne!(state.committed_config().unwrap().listen_port, 5432);
        assert!(dispatch_request(&state, "cancel_filter_update", json!({"task_id":" "})).is_err());
        // 没有凭据的旧调用方和无任务 ID 的命令仍能按原协议调用。
        let legacy = dispatch_request(
            &state,
            "update_filters",
            json!({"config":{"enabled":false,"listen_port":5432}, "filter_ids":[]}),
        )
        .unwrap()
        .0;
        assert_eq!(legacy["config_committed"], true);
        assert!(legacy["task_id"].is_null());
        let mut old = legacy;
        old.as_object_mut().unwrap().remove("config_committed");
        old.as_object_mut().unwrap().remove("task_id");
        let result: crate::service_core::FilterUpdateResult = serde_json::from_value(old).unwrap();
        assert!(result.task_id.is_none());
        assert!(!result.config_committed);
    }

    #[test]
    fn protocol_six_serves_legacy_and_new_requests_on_one_connection() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(AppState::new(
            Default::default(),
            Arc::new(Database::open_in_memory().unwrap()),
            dir.path().into(),
            dir.path().into(),
        ));
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let worker = std::thread::spawn(move || {
            let (mut server, _) = listener.accept().unwrap();
            assert!(perform_handshake(&mut server).unwrap());
            handle_requests(server, state).unwrap()
        });
        for (id, method, params) in [
            (
                1,
                "hello",
                serde_json::json!({"protocol_version":6,"app_version":"0.2.7"}),
            ),
            (2, "ping", Value::Null),
            (3, "get_preset_catalog", Value::Null),
            (4, "get_config", Value::Null),
        ] {
            write_message(
                &mut client,
                &RpcRequest {
                    id,
                    method: method.into(),
                    params,
                },
            )
            .unwrap();
            let reply: RpcResponse = read_message(&mut client).unwrap();
            assert_eq!(reply.id, id);
            assert!(reply.error.is_none());
            match id {
                1 => assert_eq!(reply.result.unwrap()["protocol_version"], 6),
                3 => assert!(reply.result.unwrap()["filters"].is_array()),
                4 => assert!(reply.result.unwrap()["listen_port"].is_number()),
                _ => (),
            }
        }
        client.shutdown(Shutdown::Both).unwrap();
        assert!(!worker.join().unwrap());
    }
}
