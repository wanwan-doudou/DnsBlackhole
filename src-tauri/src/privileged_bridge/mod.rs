use std::io::{Read, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[cfg(any(
    all(target_os = "macos", feature = "desktop"),
    target_os = "linux",
    windows
))]
mod client;
#[cfg(target_os = "macos")]
mod daemon;
#[cfg(all(feature = "system-service", target_os = "linux"))]
mod linux_daemon;
#[cfg(all(feature = "system-service", target_os = "linux"))]
pub(crate) mod linux_system_dns;
pub(crate) mod macos_system_dns;
#[cfg(any(
    target_os = "macos",
    windows,
    all(feature = "system-service", target_os = "linux")
))]
pub(crate) mod rpc_server;
#[cfg(all(target_os = "macos", feature = "desktop"))]
mod service_management;
#[cfg(any(target_os = "macos", test))]
mod socket_guard;
#[cfg(windows)]
mod windows_pipe;
#[cfg(windows)]
mod windows_service;
#[cfg(windows)]
mod windows_service_management;
#[cfg(windows)]
pub(crate) mod windows_system_dns;

#[cfg(any(
    all(target_os = "macos", feature = "desktop"),
    target_os = "linux",
    windows
))]
pub(crate) use client::ServiceClient;
#[cfg(target_os = "macos")]
pub use daemon::run_daemon;
#[cfg(all(feature = "system-service", target_os = "linux"))]
pub use linux_daemon::run_daemon as run_linux_daemon;
#[cfg(all(target_os = "macos", feature = "desktop"))]
pub(crate) use service_management::{
    cleanup_legacy_launch_agent, ensure_macos_service_current, macos_service_install,
    macos_service_open_settings, macos_service_snapshot, macos_service_uninstall,
};
#[cfg(windows)]
pub use windows_service::run_service_dispatcher as run_windows_service;

#[cfg(windows)]
pub(crate) fn write_windows_service_performance_log(message: &str) {
    if std::env::args_os().any(|argument| argument == "--windows-service") {
        windows_service::write_service_log(message);
    }
}
#[cfg(windows)]
pub(crate) use windows_service_management::{
    WindowsServiceStatus, ensure_windows_service_current, install_windows_service,
    uninstall_windows_service, windows_service_status,
};
#[cfg(windows)]
pub(crate) use windows_system_dns::WindowsSystemDnsStatus;
#[cfg(windows)]
pub fn handle_windows_service_command() -> Option<Result<(), String>> {
    use std::path::PathBuf;

    let mut arguments = std::env::args_os().skip(1);
    let command = arguments.next()?;
    if command == "--windows-service" {
        return Some(run_windows_service());
    }
    if command == "--windows-service-uninstall" {
        return Some(windows_service_management::uninstall_windows_service_elevated());
    }
    if command == "--windows-service-uninstall-request" {
        return Some(windows_service_management::uninstall_windows_service().map(|_| ()));
    }
    if command != "--windows-service-install" && command != "--windows-service-install-request" {
        return None;
    }

    let mut legacy_data_dir: Option<PathBuf> = None;
    while let Some(argument) = arguments.next() {
        if argument == "--legacy-data-dir" {
            let Some(path) = arguments.next() else {
                return Some(Err("--legacy-data-dir 缺少路径参数".to_string()));
            };
            legacy_data_dir = Some(PathBuf::from(path));
        }
    }
    let source_executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => return Some(Err(format!("读取当前程序路径失败：{error}"))),
    };
    if command == "--windows-service-install-request" {
        return Some(
            windows_service_management::install_windows_service(legacy_data_dir.as_deref())
                .and_then(|status| {
                    if status.ready {
                        return Ok(());
                    }
                    let detail = status
                        .diagnostic
                        .unwrap_or_else(|| format!("当前状态为 {:?}", status.state));
                    let error = format!("Windows DNS 服务安装后未就绪：{detail}");
                    windows_service_management::log_service_management_error(&error);
                    Err(error)
                }),
        );
    }
    Some(
        windows_service_management::install_windows_service_elevated(
            &source_executable,
            legacy_data_dir.as_deref(),
        ),
    )
}

#[cfg(any(target_os = "macos", windows))]
pub(crate) fn validate_system_dns_config(config: &crate::config::AppConfig) -> Result<(), String> {
    use std::net::Ipv4Addr;

    if config.listen_port != 53 {
        return Err("接管系统 DNS 前，请将 DNS 监听端口设置为 53".to_string());
    }
    let listen_host = config
        .listen_host
        .trim()
        .parse::<Ipv4Addr>()
        .map_err(|_| "接管系统 DNS 前，监听地址必须是 0.0.0.0 或 127.0.0.1".to_string())?;
    if listen_host != Ipv4Addr::UNSPECIFIED && listen_host != Ipv4Addr::LOCALHOST {
        return Err("接管系统 DNS 前，监听地址必须是 0.0.0.0 或 127.0.0.1".to_string());
    }
    if !config.listen_ipv6 {
        return Err("接管系统 DNS 前，请启用 IPv6 双栈监听，避免 IPv6 DNS 绕过过滤".to_string());
    }
    let ipv6 = config.listen_ipv6_host.trim().parse::<std::net::Ipv6Addr>();
    if !matches!(ipv6, Ok(ip) if ip.is_unspecified() || ip.is_loopback()) {
        return Err("接管系统 DNS 前，IPv6 监听地址必须是 :: 或 ::1".to_string());
    }
    use crate::config::UpstreamServer;
    let local_host = |host: &str| {
        let host = host.trim_matches(['[', ']']).trim_end_matches('.');
        host.eq_ignore_ascii_case("localhost")
            || host.to_ascii_lowercase().ends_with(".localhost")
            || host
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.to_canonical().is_loopback() || ip.is_unspecified())
    };
    let cyclic = |server: UpstreamServer| match server {
        UpstreamServer::Udp(addr) => {
            addr.ip().to_canonical().is_loopback() || addr.ip().is_unspecified()
        }
        UpstreamServer::UdpHostname { hostname, .. }
        | UpstreamServer::Tls { hostname, .. }
        | UpstreamServer::Quic { hostname, .. } => local_host(&hostname),
        UpstreamServer::Doh(url) => reqwest::Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(local_host))
            .unwrap_or(false),
    };
    if config
        .upstream_servers()?
        .into_iter()
        .chain(config.fallback_servers()?)
        .chain(
            config
                .domain_upstream_rule_specs()?
                .into_iter()
                .flat_map(|r| r.upstreams),
        )
        .chain(
            config
                .client_upstream_rule_specs()?
                .into_iter()
                .flat_map(|r| r.upstreams),
        )
        .any(cyclic)
        || config
            .bootstrap_servers()?
            .iter()
            .any(|a| a.ip().to_canonical().is_loopback() || a.ip().is_unspecified())
    {
        return Err("接管系统 DNS 的上游不能指向本机回环地址".into());
    }
    Ok(())
}

// 新 RPC 沿用原有握手和响应格式，旧客户端仍可调用协议 6 的所有方法。
// 协议 6：系统 DNS 状态包含活动/备份网卡详情，并支持自定义恢复地址。
// GUI 只通过本协议做配置、状态查询和日志读取，不再转发 DNS 查询。
pub const BRIDGE_PROTOCOL_VERSION: u16 = 6;
// macOS 的根目录位于密封只读系统卷（SSV）上，daemon 无法在 /run 下创建目录，
// 会以 “Read-only file system (os error 30)” 退出并被 launchd KeepAlive 无限重启；
// launchd daemon 的可写 tmpfs 是 /var/run。Linux 上 /run 为 root 可写 tmpfs，保持不变。
#[cfg(target_os = "macos")]
pub const BRIDGE_SOCKET_PATH: &str = "/var/run/dnsblackhole/service.sock";
#[cfg(not(target_os = "macos"))]
pub const BRIDGE_SOCKET_PATH: &str = "/run/dnsblackhole/service.sock";
// 单帧上限：查询日志分页（最多 200 条记录）与统计快照都远小于该值
const MAX_FRAME_SIZE: usize = 512 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MacosServiceStatus {
    pub state: MacosServiceState,
    pub enabled: bool,
    pub requires_approval: bool,
    pub expected_version: String,
    pub service_version: Option<String>,
    pub needs_repair: bool,
    /// launchd 已把作业判为 spawn failed：通常是应用升级后 BTM 里记录的启动约束
    /// （LWCR，按 helper 的 cdhash 固定）与当前 helper 不再匹配，就地 register 无法修复。
    pub blocked_by_launchd: bool,
    /// 本次调用注销并重新注册了后台服务：macOS 26 的注销会清掉用户在系统设置里的
    /// 批准，前端需要引导用户重新授权。
    pub approval_reset: bool,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MacosServiceState {
    NotRegistered,
    Enabled,
    RequiresApproval,
    NotFound,
    Unknown,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcRequest {
    pub id: u64,
    pub method: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RpcResponse {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct HelloParams {
    pub protocol_version: u16,
    pub app_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResult {
    pub protocol_version: u16,
    pub service_version: String,
}

pub fn write_message<W: Write, T: Serialize>(writer: &mut W, message: &T) -> Result<(), String> {
    let payload =
        serde_json::to_vec(message).map_err(|error| format!("序列化后台服务消息失败：{error}"))?;
    if payload.len() > MAX_FRAME_SIZE {
        return Err(format!("后台服务消息超过大小限制：{} 字节", payload.len()));
    }
    let payload_len =
        u32::try_from(payload.len()).map_err(|_| "后台服务消息长度超出范围".to_string())?;
    writer
        .write_all(&payload_len.to_be_bytes())
        .and_then(|_| writer.write_all(&payload))
        .and_then(|_| writer.flush())
        .map_err(|error| format!("写入后台服务消息失败：{error}"))
}

pub fn read_message<R: Read, T: DeserializeOwned>(reader: &mut R) -> Result<T, String> {
    let mut length = [0_u8; 4];
    reader
        .read_exact(&mut length)
        .map_err(|error| format!("读取后台服务消息长度失败：{error}"))?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > MAX_FRAME_SIZE {
        return Err(format!("后台服务消息长度无效：{length}"));
    }
    let mut payload = vec![0_u8; length];
    reader
        .read_exact(&mut payload)
        .map_err(|error| format!("读取后台服务消息失败：{error}"))?;
    serde_json::from_slice(&payload).map_err(|error| format!("解析后台服务消息失败：{error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_message_round_trip() {
        let request = RpcRequest {
            id: 7,
            method: "get_status".to_string(),
            params: serde_json::json!({ "force": true }),
        };
        let mut encoded = Vec::new();
        write_message(&mut encoded, &request).expect("请求应可编码");
        let decoded: RpcRequest = read_message(&mut encoded.as_slice()).expect("请求应可解码");
        assert_eq!(decoded.id, 7);
        assert_eq!(decoded.method, "get_status");
        assert_eq!(decoded.params["force"], true);

        let response = RpcResponse {
            id: 7,
            result: Some(serde_json::json!({ "running": true })),
            error: None,
        };
        let mut encoded = Vec::new();
        write_message(&mut encoded, &response).expect("响应应可编码");
        let decoded: RpcResponse = read_message(&mut encoded.as_slice()).expect("响应应可解码");
        assert_eq!(decoded.id, 7);
        assert!(decoded.error.is_none());
        assert_eq!(decoded.result.expect("应有结果")["running"], true);
    }

    // macOS 根目录在密封只读系统卷上，daemon 必须把 IPC socket 放在可写的 /var/run；
    // 该测试防止路径被改回 Linux 的 /run，导致 daemon 无限崩溃循环。
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_socket_path_lives_under_writable_var_run() {
        assert!(BRIDGE_SOCKET_PATH.starts_with("/var/run/"));
    }
}
