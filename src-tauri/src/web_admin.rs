use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::{
        HeaderMap, HeaderValue, Request, StatusCode, Uri,
        header::{CACHE_CONTROL, CONTENT_TYPE, COOKIE, HOST, ORIGIN, SET_COOKIE},
    },
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post},
};
use rust_embed::RustEmbed;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

use crate::{
    config::AppConfig,
    config_transfer,
    dns::RuntimeStatus,
    privileged_bridge::rpc_server,
    service_core::AppState,
    web_auth::{self, AuthFailure, AuthOutcome},
};

const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const MAX_AUTH_REQUEST_BYTES: usize = 1024;

#[derive(RustEmbed)]
#[folder = "../dist/"]
struct WebAssets;

pub(crate) struct WebAdminHandle {
    thread: Option<thread::JoinHandle<()>>,
}

impl WebAdminHandle {
    pub(crate) fn join(mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[derive(Clone)]
struct WebState {
    core: Arc<AppState>,
    request_security: Arc<RequestSecurity>,
}

struct RequestSecurity {
    allowed_hosts: HashSet<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticExportRequest {
    config: AppConfig,
    status: Option<RuntimeStatus>,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    message: String,
    /// 机器可读的原因码。前端只靠它区分"去设置密码"和"去登录"，
    /// 不去猜 403 到底是 Host 校验没过还是密码还没设。
    code: Option<&'static str>,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
            code: None,
        }
    }

    fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            message: message.into(),
            code: None,
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
            code: None,
        }
    }
}

impl From<AuthFailure> for ApiError {
    fn from(failure: AuthFailure) -> Self {
        let status = match &failure {
            // 未设密码：明确告诉调用方要先走首次设置，而不是让它去登录。
            AuthFailure::SetupRequired => StatusCode::FORBIDDEN,
            AuthFailure::AlreadyConfigured => StatusCode::CONFLICT,
            AuthFailure::Unauthenticated | AuthFailure::InvalidPassword => StatusCode::UNAUTHORIZED,
            AuthFailure::Locked { .. } => StatusCode::TOO_MANY_REQUESTS,
            AuthFailure::Invalid(_) => StatusCode::BAD_REQUEST,
            AuthFailure::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        Self {
            status,
            message: failure.message(),
            code: Some(failure.code()),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = match self.code {
            Some(code) => json!({ "error": self.message, "code": code }),
            None => json!({ "error": self.message }),
        };
        (self.status, Json(body)).into_response()
    }
}

type ApiResult<T> = Result<T, ApiError>;

pub(crate) fn start(
    core: Arc<AppState>,
    listen: &str,
    shutdown: Arc<AtomicBool>,
) -> Result<WebAdminHandle, String> {
    let address = listen
        .parse::<SocketAddr>()
        .map_err(|error| format!("Web 管理监听地址无效（{listen}）：{error}"))?;
    let listener = std::net::TcpListener::bind(address)
        .map_err(|error| format!("监听 Web 管理地址 {listen} 失败：{error}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("设置 Web 管理 listener 非阻塞失败：{error}"))?;
    let state = WebState {
        core,
        request_security: Arc::new(RequestSecurity::load()),
    };
    web_auth::log_startup_state(&state.core, listen);
    let router = router(state);

    eprintln!("Web 管理后台正在监听 http://{address}");
    let thread = thread::Builder::new()
        .name("dnsblackhole-web-admin".to_string())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    eprintln!("创建 Web 管理运行时失败：{error}");
                    return;
                }
            };
            runtime.block_on(async move {
                let listener = match tokio::net::TcpListener::from_std(listener) {
                    Ok(listener) => listener,
                    Err(error) => {
                        eprintln!("初始化 Web 管理 listener 失败：{error}");
                        return;
                    }
                };
                let service = router.into_make_service_with_connect_info::<SocketAddr>();
                let shutdown_signal = async move {
                    while !shutdown.load(Ordering::Acquire) {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                };
                if let Err(error) = axum::serve(listener, service)
                    .with_graceful_shutdown(shutdown_signal)
                    .await
                {
                    eprintln!("Web 管理后台退出：{error}");
                }
            });
        })
        .map_err(|error| format!("启动 Web 管理线程失败：{error}"))?;
    Ok(WebAdminHandle {
        thread: Some(thread),
    })
}

fn router(state: WebState) -> Router {
    // 认证挂在这一层：所有管理接口先经过 require_authentication，
    // 新增路由只要加进 protected 就自动带上认证，不存在漏挂某个 handler 的可能。
    let protected = admin_routes()
        .route(
            "/api/v1/admin/auth/password",
            post(auth_change_password).layer(DefaultBodyLimit::max(MAX_AUTH_REQUEST_BYTES)),
        )
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_authentication,
        ));
    Router::new()
        // healthcheck 与首次设置/登录必须免认证，否则容器起不来、密码也没法设。
        .route("/health", get(health))
        .route("/api/v1/admin/auth/state", get(auth_state))
        .route(
            "/api/v1/admin/auth/setup",
            post(auth_setup).layer(DefaultBodyLimit::max(MAX_AUTH_REQUEST_BYTES)),
        )
        .route(
            "/api/v1/admin/auth/login",
            post(auth_login).layer(DefaultBodyLimit::max(MAX_AUTH_REQUEST_BYTES)),
        )
        .route("/api/v1/admin/auth/logout", post(auth_logout))
        .merge(protected)
        .fallback(static_asset)
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

fn admin_routes() -> Router<WebState> {
    Router::new()
        .route("/api/v1/admin/platform", get(get_platform_info))
        .route(
            "/api/v1/admin/health/protection",
            get(get_protection_health),
        )
        .route("/api/v1/admin/clients/insights", post(get_client_insights))
        .route("/api/v1/admin/diagnostics/trace", post(diagnose_dns))
        .route("/api/v1/admin/presets", get(get_preset_catalog))
        .route("/api/v1/admin/version", get(version))
        .route("/api/v1/admin/config", get(get_config).put(save_config))
        .route("/api/v1/admin/config/import", post(import_config))
        .route("/api/v1/admin/storage", get(get_storage_info))
        .route("/api/v1/admin/status", get(get_status))
        .route("/api/v1/admin/status/query", post(query_status))
        .route("/api/v1/admin/query-logs/search", post(search_query_logs))
        .route("/api/v1/admin/query-logs", delete(clear_query_logs))
        .route("/api/v1/admin/query-logs/rule", post(apply_query_log_rule))
        .route("/api/v1/admin/rules/analyze", post(analyze_custom_rules))
        .route("/api/v1/admin/diagnostics/query", post(run_dns_diagnostic))
        .route(
            "/api/v1/admin/diagnostics/export",
            post(export_diagnostic_report),
        )
        .route("/api/v1/admin/statistics", delete(clear_statistics))
        .route(
            "/api/v1/admin/security-events",
            delete(clear_security_events),
        )
        .route("/api/v1/admin/filters/prepare", post(prepare_filter_update))
        .route("/api/v1/admin/filters/update", post(update_filters))
        .route("/api/v1/admin/filters/progress", get(get_filter_progress))
        .route("/api/v1/admin/filters/cancel", post(cancel_filter_update))
        .route("/api/v1/admin/filters/cache", delete(clear_filter_cache))
        .route("/api/v1/admin/dns/start", post(start_dns))
        .route("/api/v1/admin/dns/stop", post(stop_dns))
        .route("/api/v1/admin/dns/pause", post(pause_protection))
        .route("/api/v1/admin/dns/resume", post(resume_protection))
        .route("/api/v1/admin/dns/cache", delete(clear_dns_cache))
        .route("/api/v1/admin/system-dns", get(get_system_dns))
        .route(
            "/api/v1/admin/system-dns/takeover",
            post(take_over_system_dns),
        )
        .route("/api/v1/admin/system-dns/restore", post(restore_system_dns))
}

impl RequestSecurity {
    fn load() -> Self {
        let allowed_hosts = std::env::var("DNSBLACKHOLE_WEB_ALLOWED_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(|value| value.trim().to_ascii_lowercase())
            .filter(|value| !value.is_empty())
            .collect();
        Self { allowed_hosts }
    }

    fn validate(&self, headers: &HeaderMap, require_origin: bool) -> ApiResult<()> {
        let host = headers
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .ok_or_else(|| ApiError::forbidden("请求缺少 Host"))?;
        let hostname =
            hostname_from_host_header(host).ok_or_else(|| ApiError::forbidden("Host 格式无效"))?;
        let allowed = hostname == "localhost"
            || hostname.parse::<IpAddr>().is_ok()
            || self.allowed_hosts.contains(&hostname);
        if !allowed {
            return Err(ApiError::forbidden("Host 不在允许列表中"));
        }
        if require_origin {
            let origin = headers
                .get(ORIGIN)
                .and_then(|value| value.to_str().ok())
                .ok_or_else(|| ApiError::forbidden("修改请求缺少 Origin"))?;
            if origin != format!("http://{host}") && origin != format!("https://{host}") {
                return Err(ApiError::forbidden("Origin 与 Host 不匹配"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct PasswordRequest {
    password: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ChangePasswordRequest {
    current_password: String,
    new_password: String,
}

/// 认证中间件。这是唯一的注入点：受保护路由全部经过它。
async fn require_authentication(
    State(state): State<WebState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    match authorize_request(&state.core, request.headers()) {
        AuthOutcome::Authorized => next.run(request).await,
        AuthOutcome::Rejected(failure) => ApiError::from(failure).into_response(),
    }
}

fn authorize_request(core: &AppState, headers: &HeaderMap) -> AuthOutcome {
    let cookie = headers.get(COOKIE).and_then(|value| value.to_str().ok());
    let background = headers
        .get("x-dnsblackhole-background")
        .is_some_and(|value| value == "1");
    web_auth::authorize(core, cookie, !background)
}

/// 首屏用它决定进首次设置页、登录页还是直接进后台。免认证。
async fn auth_state(State(state): State<WebState>, headers: HeaderMap) -> ApiResult<Response> {
    state.request_security.validate(&headers, false)?;
    let outcome = authorize_request(&state.core, &headers);
    let (configured, authenticated) = match &outcome {
        AuthOutcome::Authorized => (true, true),
        AuthOutcome::Rejected(AuthFailure::SetupRequired) => (false, false),
        AuthOutcome::Rejected(AuthFailure::Unauthenticated) => (true, false),
        AuthOutcome::Rejected(failure) => return Err(ApiError::from(failure.clone())),
    };
    Ok(Json(json!({
        "passwordConfigured": configured,
        "authenticated": authenticated,
    }))
    .into_response())
}

async fn auth_setup(
    State(state): State<WebState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<PasswordRequest>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    let core = Arc::clone(&state.core);
    let client = peer.ip();
    let token =
        blocking(move || web_auth::setup_password(&core, client, &request.password)).await??;
    Ok(session_response(&state, &token))
}

async fn auth_login(
    State(state): State<WebState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<PasswordRequest>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    let core = Arc::clone(&state.core);
    let client = peer.ip();
    let token = blocking(move || web_auth::login(&core, client, &request.password)).await??;
    Ok(session_response(&state, &token))
}

async fn auth_logout(State(state): State<WebState>, headers: HeaderMap) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    let cookie = header_text(&headers, COOKIE);
    web_auth::logout(&state.core, cookie.as_deref());
    // 仅撤销服务端会话，不下发无条件 Set-Cookie(Max-Age=0)，
    // 避免并发登录场景下迟到的旧注销响应误删同源新签发的会话 Cookie。
    Ok(Json(json!({ "ok": true })).into_response())
}

async fn auth_change_password(
    State(state): State<WebState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(request): Json<ChangePasswordRequest>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    let core = Arc::clone(&state.core);
    let client = peer.ip();
    let cookie = header_text(&headers, COOKIE);
    blocking(move || {
        web_auth::change_password(
            &core,
            client,
            cookie.as_deref(),
            &request.current_password,
            &request.new_password,
        )
    })
    .await??;
    Ok(Json(json!({ "ok": true })).into_response())
}

/// Argon2id 单次校验是几十毫秒级的 CPU 工作，不能压在 async 执行器上。
async fn blocking<T, F>(task: F) -> ApiResult<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(task)
        .await
        .map_err(|error| ApiError::internal(format!("认证任务异常：{error}")))
}

fn session_response(state: &WebState, token: &str) -> Response {
    let mut response = Json(json!({ "ok": true })).into_response();
    set_cookie(
        &mut response,
        &web_auth::session_cookie(token, web_auth::secure_cookie_enabled(&state.core)),
    );
    response
}

fn set_cookie(response: &mut Response, value: &str) {
    match HeaderValue::from_str(value) {
        Ok(header) => {
            response.headers_mut().insert(SET_COOKIE, header);
        }
        Err(error) => eprintln!("构造会话 Cookie 失败：{error}"),
    }
}

fn header_text(headers: &HeaderMap, name: axum::http::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

async fn version(State(state): State<WebState>, headers: HeaderMap) -> ApiResult<Response> {
    state.request_security.validate(&headers, false)?;
    Ok(Json(env!("CARGO_PKG_VERSION")).into_response())
}

async fn health(State(state): State<WebState>) -> Response {
    let status = state.core.status(false);
    Json(json!({
        "status": if status.running { "ok" } else { "degraded" },
        "dnsRunning": status.running,
        "version": env!("CARGO_PKG_VERSION")
    }))
    .into_response()
}

macro_rules! read_handler {
    ($name:ident, $method:literal, $params:expr) => {
        async fn $name(State(state): State<WebState>, headers: HeaderMap) -> ApiResult<Response> {
            state.request_security.validate(&headers, false)?;
            dispatch(&state, $method, $params).await
        }
    };
}

macro_rules! mutation_handler {
    ($name:ident, $method:literal) => {
        async fn $name(State(state): State<WebState>, headers: HeaderMap) -> ApiResult<Response> {
            state.request_security.validate(&headers, true)?;
            dispatch(&state, $method, Value::Null).await
        }
    };
}

read_handler!(get_protection_health, "get_protection_health", Value::Null);
read_handler!(get_preset_catalog, "get_preset_catalog", Value::Null);
async fn get_platform_info(
    State(state): State<WebState>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, false)?;
    let p = tokio::task::spawn_blocking(|| crate::platform::platform_info(true))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::internal)?;
    Ok(Json(p).into_response())
}
async fn get_client_insights(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    dispatch(&state, "get_client_insights", params).await
}
async fn diagnose_dns(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    dispatch(&state, "diagnose_dns", params).await
}
read_handler!(get_config, "get_config", Value::Null);
// api.ts 的 WEB_ROUTES 一直有这条，但 router 里漏了，Web 模式下「数据存储」占用一直是 404
read_handler!(get_storage_info, "get_storage_info", Value::Null);
read_handler!(
    get_status,
    "get_status",
    json!({
        "force_log_stats": false,
        "include_log_stats": true,
        "statistics_hours": null
    })
);
read_handler!(
    get_filter_progress,
    "get_filter_update_progress",
    Value::Null
);
read_handler!(get_system_dns, "get_linux_system_dns_status", Value::Null);

mutation_handler!(clear_query_logs, "clear_query_logs");
mutation_handler!(clear_statistics, "clear_statistics");
mutation_handler!(clear_security_events, "clear_security_events");
mutation_handler!(clear_filter_cache, "clear_filter_cache");
mutation_handler!(start_dns, "start_dns");
mutation_handler!(stop_dns, "stop_dns");
mutation_handler!(resume_protection, "resume_protection");
mutation_handler!(clear_dns_cache, "clear_dns_cache");
mutation_handler!(take_over_system_dns, "take_over_linux_system_dns");
mutation_handler!(restore_system_dns, "restore_linux_system_dns");

async fn save_config(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(config): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    dispatch(&state, "save_config", json!({ "config": config })).await
}

async fn import_config(
    State(state): State<WebState>,
    headers: HeaderMap,
    content: String,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    let config = config_transfer::parse_imported_config(&content).map_err(ApiError::bad_request)?;
    Ok(Json(config).into_response())
}

async fn query_status(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(mut params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    rename_field(&mut params, "force", "force_log_stats");
    rename_field(&mut params, "includeLogStats", "include_log_stats");
    rename_field(&mut params, "statisticsHours", "statistics_hours");
    dispatch(&state, "get_status", params).await
}

async fn analyze_custom_rules(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    dispatch(&state, "analyze_custom_rules", params).await
}

async fn search_query_logs(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(mut params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    rename_field(&mut params, "queryType", "query_type");
    rename_field(&mut params, "pageSize", "page_size");
    dispatch(&state, "get_query_logs", params).await
}

async fn apply_query_log_rule(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    dispatch(&state, "apply_query_log_rule", params).await
}

async fn run_dns_diagnostic(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(mut params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    rename_field(&mut params, "queryType", "query_type");
    rename_field(&mut params, "clientIp", "client_ip");
    dispatch(&state, "run_dns_diagnostic", params).await
}

async fn export_diagnostic_report(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(request): Json<DiagnosticExportRequest>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    Ok(Json(config_transfer::diagnostic_report(
        request.config,
        request.status,
    ))
    .into_response())
}

async fn prepare_filter_update(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    dispatch(&state, "prepare_filter_update", params).await
}

async fn update_filters(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    dispatch(&state, "update_filters", params).await
}

async fn cancel_filter_update(
    State(state): State<WebState>,
    headers: HeaderMap,
    body: String,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    let params = if body.trim().is_empty() {
        Value::Null
    } else {
        serde_json::from_str::<Value>(&body)
            .map_err(|error| ApiError::bad_request(format!("取消清单更新参数格式无效：{error}")))?
    };
    dispatch(&state, "cancel_filter_update", params).await
}

async fn pause_protection(
    State(state): State<WebState>,
    headers: HeaderMap,
    Json(mut params): Json<Value>,
) -> ApiResult<Response> {
    state.request_security.validate(&headers, true)?;
    rename_field(&mut params, "durationSeconds", "duration_seconds");
    dispatch(&state, "pause_protection", params).await
}

async fn dispatch(state: &WebState, method: &'static str, params: Value) -> ApiResult<Response> {
    let core = Arc::clone(&state.core);
    let result =
        tokio::task::spawn_blocking(move || rpc_server::dispatch_request(&core, method, params))
            .await
            .map_err(|error| ApiError::internal(format!("管理任务异常：{error}")))?
            .map_err(ApiError::bad_request)?;
    if result.1 {
        return Err(ApiError::bad_request("该操作需要通过本机 CLI 完成"));
    }
    Ok(Json(result.0).into_response())
}

async fn static_asset(uri: Uri) -> Response {
    let request_path = uri.path().trim_start_matches('/');
    if request_path == "api" || request_path.starts_with("api/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    let asset_path = if request_path.is_empty() {
        "index.html"
    } else {
        request_path
    };
    let (asset, served_path) = match WebAssets::get(asset_path) {
        Some(asset) => (asset, asset_path),
        None => match WebAssets::get("index.html") {
            Some(asset) => (asset, "index.html"),
            None => return (StatusCode::INTERNAL_SERVER_ERROR, "Web 资源未嵌入").into_response(),
        },
    };
    let mime = mime_guess::from_path(served_path).first_or_octet_stream();
    let mut response = Response::new(Body::from(asset.data.into_owned()));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_str(mime.as_ref())
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    let cache = if served_path.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static(cache));
    response
}

async fn security_headers(request: Request<Body>, next: Next) -> Response {
    let is_api = request.uri().path().starts_with("/api/") || request.uri().path() == "/health";
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
        ),
    );
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    if is_api {
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

fn hostname_from_host_header(host: &str) -> Option<String> {
    if let Some(rest) = host.strip_prefix('[') {
        return rest
            .split_once(']')
            .map(|(hostname, _)| hostname.to_ascii_lowercase());
    }
    let hostname = host
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|character| character.is_ascii_digit()))
        .map(|(hostname, _)| hostname)
        .unwrap_or(host);
    (!hostname.is_empty()).then(|| hostname.to_ascii_lowercase())
}

fn rename_field(value: &mut Value, from: &str, to: &str) {
    if let Some(object) = value.as_object_mut()
        && let Some(field) = object.remove(from)
    {
        object.insert(to.to_string(), field);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestServer {
        _temp: tempfile::TempDir,
        core: Arc<AppState>,
        shutdown: Arc<AtomicBool>,
        server: Option<WebAdminHandle>,
        origin: String,
        token: String,
        client: reqwest::blocking::Client,
    }
    impl Drop for TestServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            self.server.take().unwrap().join();
        }
    }
    fn test_server() -> TestServer {
        use crate::database::Database;
        let temp = tempfile::tempdir().unwrap();
        let saved = AppConfig {
            enabled: false,
            listen_host: "127.0.0.1".into(),
            listen_port: 5353,
            ..Default::default()
        };
        let db = Arc::new(Database::open_in_memory().unwrap());
        db.save_config(&saved).unwrap();
        let core = Arc::new(AppState::new(
            saved,
            db,
            temp.path().into(),
            temp.path().into(),
        ));
        let password = "fixture-password";
        web_auth::set_password_locally(&core, password, web_auth::PasswordOrigin::LocalCli)
            .unwrap();
        let token = web_auth::login(&core, std::net::Ipv4Addr::LOCALHOST.into(), password).unwrap();

        let address = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server = start(
            Arc::clone(&core),
            &address.to_string(),
            Arc::clone(&shutdown),
        )
        .unwrap();
        let origin = format!("http://{address}");
        let client = reqwest::blocking::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(45))
            .build()
            .unwrap();
        TestServer {
            _temp: temp,
            core,
            shutdown,
            server: Some(server),
            origin,
            token,
            client,
        }
    }

    #[test]
    fn authenticated_filter_routes_preserve_task_identity_and_pre_cancel() {
        let server = test_server();
        let request = |route: &str, body: Value| {
            server
                .client
                .post(format!("{}/api/v1/admin/filters/{route}", server.origin))
                .header("origin", &server.origin)
                .header("content-type", "application/json")
                .body(body.to_string())
        };
        let id = json!({"task_id": "web-test"});
        assert_eq!(
            request("prepare", id.clone()).send().unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        let cookie = format!("{}={}", web_auth::SESSION_COOKIE, server.token);
        let post = |route: &str, body: Value| -> Value {
            let reply = request(route, body)
                .header("cookie", &cookie)
                .send()
                .unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            serde_json::from_str(&reply.text().unwrap()).unwrap()
        };
        let ticket = post("prepare", id.clone());
        assert!(ticket.is_string());
        post("cancel", id);
        let result = post(
            "update",
            json!({
                "task_id":"web-test", "ticket":ticket, "filter_ids":[],
                "config":{"enabled":false, "listen_port":5432}
            }),
        );
        assert_eq!(result["task_id"], "web-test");
        assert_eq!(result["config_committed"], false);
        assert_eq!(server.core.committed_config().unwrap().listen_port, 5353);
        let progress = server
            .client
            .get(format!("{}/api/v1/admin/filters/progress", server.origin))
            .header("cookie", &cookie)
            .send()
            .unwrap()
            .text()
            .unwrap();
        let progress: Value = serde_json::from_str(&progress).unwrap();
        let task = &progress["recent_tasks"][0];
        assert_eq!(task["task_id"], "web-test");
        assert_eq!(task["phase"], "finished");
        assert_eq!(task["succeeded"], true);
        assert_eq!(task["config_committed"], false);
        assert_eq!(task["cancel_requested"], true);
    }

    #[test]
    fn authenticated_config_route_rejects_future_schema_and_preserves_legacy_omissions() {
        use crate::config::CURRENT_CONFIG_SCHEMA_VERSION;
        let server = test_server();
        let TestServer {
            core,
            client,
            origin,
            token,
            ..
        } = &server;
        let put = |body: Value| {
            client
                .put(format!("{origin}/api/v1/admin/config"))
                .header("origin", origin.as_str())
                .header("cookie", format!("{}={token}", web_auth::SESSION_COOKIE))
                .header("content-type", "application/json")
                .body(body.to_string())
                .send()
                .and_then(|response| Ok((response.status(), response.text()?)))
        };
        let future = put(
            json!({"schema_version": CURRENT_CONFIG_SCHEMA_VERSION + 1, "listen_port":"invalid"}),
        );
        let legacy = put(json!({"schema_version": 8, "blacklist":"||web-save.example^"}));
        let (status, error) = future.unwrap();
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(error.contains("高于当前支持的版本"), "{error}");
        assert_eq!(legacy.unwrap().0, StatusCode::OK);
        let current = core.database.load_config().unwrap().unwrap();
        assert_eq!(current.blacklist, "||web-save.example^");
        assert_eq!(current.listen_port, 5353);
        assert!(!current.enabled);
    }

    #[test]
    fn background_polls_expire_at_the_last_interaction_and_return_401() {
        let server = test_server();
        let idle = Duration::from_secs(
            u64::from(
                server
                    .core
                    .current_config()
                    .unwrap()
                    .web_admin_session_idle_minutes,
            ) * 60,
        );
        let half = idle / 2;
        let cookie = format!("{}={}", web_auth::SESSION_COOKIE, server.token);
        let get = |path: &str| {
            server
                .client
                .get(format!("{}/api/v1/admin/{path}", server.origin))
                .header("cookie", &cookie)
        };
        let poll = |path: &str| {
            get(path)
                .header("X-DnsBlackhole-Background", "1")
                .send()
                .unwrap()
        };
        let advance = || server.core.web_auth.age_sessions(half);

        advance();
        assert_eq!(get("status").send().unwrap().status(), StatusCode::OK);
        advance();
        assert_eq!(poll("health/protection").status(), StatusCode::OK);
        let logs = server
            .client
            .post(format!("{}/api/v1/admin/query-logs/search", server.origin))
            .header("origin", &server.origin)
            .header("cookie", &cookie)
            .header("X-DnsBlackhole-Background", "1")
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .unwrap();
        assert_eq!(logs.status(), StatusCode::OK);
        advance();
        let expired = poll("status");
        assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
        let error: Value = serde_json::from_str(&expired.text().unwrap()).unwrap();
        assert_eq!(error["code"], "unauthenticated");
        assert_eq!(
            get("status").send().unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn new_admin_routes_require_sessions_and_serve_the_locked_dtos() {
        let server = test_server();
        let cases = [
            ("platform", None, "runtime_kind", json!("web_admin")),
            ("health/protection", None, "dns_running", json!(false)),
            ("presets", None, "filters", Value::Null),
            (
                "clients/insights",
                Some(json!({"limit": 8})),
                "clients",
                json!([]),
            ),
            (
                "diagnostics/trace",
                Some(json!({"domain":"192.168.1.7","queryType":"PTR","mode":"preview"})),
                "normalized_domain",
                json!("7.1.168.192.in-addr.arpa"),
            ),
        ];
        for (route, body, field, expected) in cases {
            let url = format!("{}/api/v1/admin/{route}", server.origin);
            let request = || match &body {
                Some(body) => server
                    .client
                    .post(&url)
                    .header("content-type", "application/json")
                    .header("origin", &server.origin)
                    .body(body.to_string()),
                None => server.client.get(&url),
            };
            assert_eq!(
                request().send().unwrap().status(),
                StatusCode::UNAUTHORIZED,
                "{route}"
            );
            let reply = request()
                .header(
                    "cookie",
                    format!("{}={}", web_auth::SESSION_COOKIE, server.token),
                )
                .send()
                .unwrap();
            let status = reply.status();
            let payload = reply.text().unwrap();
            assert_eq!(status, StatusCode::OK, "{route}: {payload}");
            let payload: Value = serde_json::from_str(&payload).unwrap();
            if route == "presets" {
                assert!(
                    payload[field]
                        .as_array()
                        .unwrap()
                        .iter()
                        .all(|f| f["url"].as_str().unwrap().starts_with("https://"))
                );
                assert!(!payload["upstreams"].as_array().unwrap().is_empty());
            } else {
                assert_eq!(payload[field], expected, "{route}");
            }
        }
    }

    #[test]
    fn logout_revokes_session_without_emitting_unconditional_cookie_clear() {
        let server = test_server();
        let first_cookie = format!("{}={}", web_auth::SESSION_COOKIE, server.token);

        // 模拟另一标签页登录签发第二个活跃会话。
        let login_reply = server
            .client
            .post(format!("{}/api/v1/admin/auth/login", server.origin))
            .header("origin", &server.origin)
            .header("content-type", "application/json")
            .body(json!({ "password": "fixture-password" }).to_string())
            .send()
            .unwrap();
        assert_eq!(login_reply.status(), StatusCode::OK);
        let second_set_cookie = login_reply
            .headers()
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("登录响应应下发新会话 Cookie")
            .to_string();
        let second_cookie = second_set_cookie
            .split(';')
            .next()
            .expect("Cookie 格式应包含键值")
            .to_string();
        assert_ne!(first_cookie, second_cookie);

        // 旧标签页随后注销旧会话：服务端必须撤销旧令牌，且不得下发 Set-Cookie 清除新会话。
        let logout_reply = server
            .client
            .post(format!("{}/api/v1/admin/auth/logout", server.origin))
            .header("origin", &server.origin)
            .header("cookie", &first_cookie)
            .send()
            .unwrap();
        assert_eq!(logout_reply.status(), StatusCode::OK);
        assert!(
            logout_reply.headers().get(SET_COOKIE).is_none(),
            "注销响应不应下发无条件 Set-Cookie(Max-Age=0) 以免误删并发新会话"
        );

        // 旧令牌已彻底失效，新会话完全不受影响。
        assert_eq!(
            server
                .client
                .get(format!("{}/api/v1/admin/status", server.origin))
                .header("cookie", &first_cookie)
                .send()
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let first_state: Value = serde_json::from_str(
            &server
                .client
                .get(format!("{}/api/v1/admin/auth/state", server.origin))
                .header("cookie", &first_cookie)
                .send()
                .unwrap()
                .text()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(first_state["authenticated"], json!(false));

        assert_eq!(
            server
                .client
                .get(format!("{}/api/v1/admin/status", server.origin))
                .header("cookie", &second_cookie)
                .send()
                .unwrap()
                .status(),
            StatusCode::OK
        );
    }

    #[test]
    fn host_parser_supports_ipv4_ipv6_and_names() {
        assert_eq!(
            hostname_from_host_header("192.168.1.2:3000").as_deref(),
            Some("192.168.1.2")
        );
        assert_eq!(
            hostname_from_host_header("[::1]:3000").as_deref(),
            Some("::1")
        );
        assert_eq!(
            hostname_from_host_header("LOCALHOST:3000").as_deref(),
            Some("localhost")
        );
    }
}
