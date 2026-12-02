#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::Duration;
#[cfg(windows)]
use std::time::Instant;

use serde::{Serialize, de::DeserializeOwned};

#[cfg(unix)]
use super::BRIDGE_SOCKET_PATH;
#[cfg(windows)]
use super::windows_pipe::WindowsPipeStream;
use super::{
    BRIDGE_PROTOCOL_VERSION, HelloParams, HelloResult, RpcRequest, RpcResponse, read_message,
    write_message,
};

#[cfg(unix)]
const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const EXPECTED_SERVICE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(unix)]
type ServiceStream = UnixStream;
#[cfg(windows)]
type ServiceStream = WindowsPipeStream;

pub(crate) struct ServiceClient;

impl ServiceClient {
    #[cfg(unix)]
    pub(crate) fn probe() -> Result<HelloResult, String> {
        let (mut stream, hello) = connect_and_hello()?;
        verify_connection_alive(&mut stream)?;
        Ok(hello)
    }

    #[cfg(windows)]
    pub(crate) fn probe_with_timeout(timeout: Duration) -> Result<HelloResult, String> {
        let started = Instant::now();
        let timeout_ms = timeout.as_millis().min(u128::from(u32::MAX)) as u32;
        let result = (|| {
            let (mut stream, hello) = connect_and_hello_with_timeout(timeout_ms)?;
            verify_connection_alive(&mut stream)?;
            Ok(hello)
        })();
        crate::performance::log("IPC 客户端", "服务就绪探测", started);
        result
    }

    pub(crate) fn call<P, R>(method: &str, params: &P) -> Result<R, String>
    where
        P: Serialize + ?Sized,
        R: DeserializeOwned,
    {
        Self::call_with_version_policy(method, params, true)
    }

    // 只有 macOS 的服务管理在重装后需要请求服务自重启
    #[cfg(target_os = "macos")]
    pub(crate) fn request_restart() -> Result<(), String> {
        Self::call_with_version_policy("restart_service", &serde_json::json!({}), false)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn lock_macos_uninstall() -> Result<UnixStream, String> {
        let (mut stream, _) = connect_and_hello()?;
        write_message(
            &mut stream,
            &RpcRequest {
                id: 2,
                method: "begin_macos_service_uninstall".into(),
                params: serde_json::Value::Null,
            },
        )?;
        read_result::<bool>(&mut stream, 2)?;
        Ok(stream)
    }

    fn call_with_version_policy<P, R>(
        method: &str,
        params: &P,
        require_current_version: bool,
    ) -> Result<R, String>
    where
        P: Serialize + ?Sized,
        R: DeserializeOwned,
    {
        let params =
            serde_json::to_value(params).map_err(|e| format!("构造后台服务请求失败：{e}"))?;
        let lane = match method {
            "update_filters" | "clear_filter_cache" => &FILTERS,
            "diagnose_dns" | "run_dns_diagnostic" => &DIAGNOSTICS,
            "get_protection_health" => &HEALTH,
            _ => &NORMAL,
        };
        let mut slot = lane.lock().map_err(|_| "后台服务连接锁已损坏")?;
        let read_only = method.starts_with("get_")
            || method.starts_with("inspect_")
            || method == "analyze_custom_rules";
        exchange(&mut slot, method, params, read_only, || {
            let (stream, hello) = connect_and_hello()?;
            #[cfg(windows)]
            let mut stream = stream;
            if require_current_version && hello.service_version != EXPECTED_SERVICE_VERSION {
                return Err(format!(
                    "DNS 后台服务版本不一致：应用 {}，服务 {}。请安装或修复后台服务",
                    EXPECTED_SERVICE_VERSION, hello.service_version
                ));
            }
            let timeout = Duration::from_secs(
                if matches!(method, "update_filters" | "clear_filter_cache") {
                    180
                } else {
                    30
                },
            );
            #[cfg(unix)]
            {
                stream
                    .set_read_timeout(Some(timeout))
                    .and_then(|()| stream.set_write_timeout(Some(timeout)))
                    .map_err(|e| e.to_string())?;
            }
            #[cfg(windows)]
            stream.set_timeout(timeout);
            Ok(stream)
        })
    }
}

struct Connection<S> {
    stream: S,
    id: u64,
}
type Lane = std::sync::Mutex<Option<Connection<ServiceStream>>>;
static NORMAL: Lane = Lane::new(None);
static FILTERS: Lane = Lane::new(None);
static DIAGNOSTICS: Lane = Lane::new(None);
static HEALTH: Lane = Lane::new(None);

impl<S: std::io::Read + std::io::Write> Connection<S> {
    fn send(&mut self, method: &str, params: &serde_json::Value) -> Result<RpcResponse, String> {
        self.id = self.id.checked_add(1).ok_or("后台服务请求编号耗尽")?;
        write_message(
            &mut self.stream,
            &RpcRequest {
                id: self.id,
                method: method.into(),
                params: params.clone(),
            },
        )?;
        let response: RpcResponse = read_message(&mut self.stream)?;
        if response.id != self.id {
            return Err("后台服务响应编号不匹配".into());
        }
        Ok(response)
    }
}

fn exchange<S: std::io::Read + std::io::Write, R: DeserializeOwned>(
    slot: &mut Option<Connection<S>>,
    method: &str,
    params: serde_json::Value,
    read_only: bool,
    mut connect: impl FnMut() -> Result<S, String>,
) -> Result<R, String> {
    for attempt in 0..2 {
        let reused = slot.is_some();
        if slot.is_none() {
            *slot = Some(Connection {
                stream: connect()?,
                id: 1,
            });
        }
        let connection = slot.as_mut().expect("连接已建立");
        // 修改操作先探活。请求已送达而响应丢失时，重发可能重复清库、迁移或延长暂停时间。
        if reused && !read_only && connection.send("ping", &serde_json::Value::Null).is_err() {
            *slot = None;
            continue;
        }
        match connection.send(method, &params) {
            Ok(response) => {
                if let Some(error) = response.error {
                    return Err(error);
                }
                return serde_json::from_value(response.result.unwrap_or_default())
                    .map_err(|e| format!("解析后台服务响应失败：{e}"));
            }
            Err(error) => {
                *slot = None;
                if !read_only || attempt == 1 {
                    return Err(error);
                }
            }
        }
    }
    Err("无法重建后台服务连接".into())
}

/// 握手后的连接存活性检查：旧版服务不认识 ping 会返回错误响应，
/// 但能收到完整响应就说明连接在握手后仍可用、服务只是版本旧；
/// 只有写入失败、连接被关闭或超时等传输层错误才判定为断管。
fn verify_connection_alive(stream: &mut ServiceStream) -> Result<(), String> {
    let request = RpcRequest {
        id: 2,
        method: "ping".to_string(),
        params: serde_json::Value::Null,
    };
    write_message(stream, &request)?;
    let response: RpcResponse = read_message(stream)?;
    if response.id != request.id {
        return Err(format!(
            "后台服务响应编号不匹配：期望 {}，收到 {}",
            request.id, response.id
        ));
    }
    Ok(())
}

fn connect_and_hello() -> Result<(ServiceStream, HelloResult), String> {
    #[cfg(unix)]
    let stream = UnixStream::connect(BRIDGE_SOCKET_PATH).map_err(|error| {
        // 区分“服务根本没在运行”（socket 不存在或无人监听）与其他连接故障，
        // 前者最常见的原因是服务尚未安装、等待系统设置批准或正在启动。
        #[cfg(target_os = "macos")]
        let hint = match error.kind() {
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound => {
                "后台服务未在运行。若已安装，请在“系统设置 → 通用 → 登录项与扩展”中\
                批准 DnsBlackhole 后稍候重试；若未安装，请在设置中点击“安装或修复”"
            }
            _ => "请先在设置中安装或修复后台服务",
        };
        #[cfg(target_os = "linux")]
        let hint = match error.kind() {
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound => {
                "后台服务未在运行，请检查 systemctl status dnsblackhole"
            }
            _ => "请检查本机后台服务与 /run/dnsblackhole/service.sock 权限",
        };
        format!("无法连接 DNS 后台服务，{hint}：{error}")
    })?;
    #[cfg(windows)]
    let stream = WindowsPipeStream::connect()?;
    finish_hello(stream)
}

#[cfg(windows)]
fn connect_and_hello_with_timeout(timeout_ms: u32) -> Result<(ServiceStream, HelloResult), String> {
    let stream = WindowsPipeStream::connect_with_timeout(timeout_ms)?;
    finish_hello(stream)
}

fn finish_hello(mut stream: ServiceStream) -> Result<(ServiceStream, HelloResult), String> {
    #[cfg(unix)]
    stream
        .set_read_timeout(Some(RPC_TIMEOUT))
        .map_err(|error| format!("设置后台服务读取超时失败：{error}"))?;
    #[cfg(unix)]
    stream
        .set_write_timeout(Some(RPC_TIMEOUT))
        .map_err(|error| format!("设置后台服务写入超时失败：{error}"))?;

    let request = RpcRequest {
        id: 1,
        method: "hello".to_string(),
        params: serde_json::to_value(HelloParams {
            protocol_version: BRIDGE_PROTOCOL_VERSION,
            app_version: EXPECTED_SERVICE_VERSION.to_string(),
        })
        .map_err(|error| format!("构造后台服务握手失败：{error}"))?,
    };
    write_message(&mut stream, &request)?;
    let hello: HelloResult = read_result(&mut stream, 1)?;
    if hello.protocol_version != BRIDGE_PROTOCOL_VERSION {
        return Err(format!(
            "DNS 后台服务协议版本不兼容：应用 {}，服务 {}。请安装或修复后台服务",
            BRIDGE_PROTOCOL_VERSION, hello.protocol_version
        ));
    }
    Ok((stream, hello))
}

fn read_result<R: DeserializeOwned>(
    stream: &mut ServiceStream,
    expected_id: u64,
) -> Result<R, String> {
    let response: RpcResponse = read_message(stream)?;
    if response.id != expected_id {
        return Err(format!(
            "后台服务响应编号不匹配：期望 {expected_id}，收到 {}",
            response.id
        ));
    }
    if let Some(error) = response.error {
        return Err(error);
    }
    let result = response
        .result
        .ok_or_else(|| "后台服务响应缺少结果".to_string())?;
    serde_json::from_value(result).map_err(|error| format!("解析后台服务响应失败：{error}"))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::thread;

    use super::*;

    fn stream_pair() -> (UnixStream, UnixStream) {
        let (client, server) = UnixStream::pair().expect("应能创建 Unix socket 对");
        client
            .set_read_timeout(Some(RPC_TIMEOUT))
            .expect("应能设置客户端读取超时");
        client
            .set_write_timeout(Some(RPC_TIMEOUT))
            .expect("应能设置客户端写入超时");
        (client, server)
    }

    #[test]
    fn connection_check_tolerates_error_response_from_old_service() {
        let (mut client, mut server) = stream_pair();

        let server_thread = thread::spawn(move || -> Result<(), String> {
            let request: RpcRequest = read_message(&mut server)?;
            write_message(
                &mut server,
                &RpcResponse {
                    id: request.id,
                    result: None,
                    error: Some(format!("未知的后台服务方法：{}", request.method)),
                },
            )
        });

        verify_connection_alive(&mut client).expect("旧服务的错误响应应视为连接存活");
        server_thread
            .join()
            .expect("服务端测试线程不应 panic")
            .expect("服务端应能读取请求并应答");
    }

    #[test]
    fn connection_check_fails_when_peer_closed_after_handshake() {
        let (mut client, server) = stream_pair();
        drop(server);

        assert!(verify_connection_alive(&mut client).is_err());
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use std::{
        cell::Cell,
        io::{Cursor, Read, Write},
    };
    #[derive(Default)]
    struct Peer {
        responses: Cursor<Vec<u8>>,
        requests: Vec<u8>,
    }
    impl Read for Peer {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            self.responses.read(out)
        }
    }
    impl Write for Peer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.requests.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    fn peer(responses: &[(u64, bool)]) -> Peer {
        let mut bytes = vec![];
        for &(id, ok) in responses {
            write_message(
                &mut bytes,
                &RpcResponse {
                    id,
                    result: ok.then(|| serde_json::json!(id)),
                    error: (!ok).then(|| "业务失败".into()),
                },
            )
            .unwrap();
        }
        Peer {
            responses: Cursor::new(bytes),
            requests: vec![],
        }
    }
    #[test]
    fn reuse_increments_ids_and_reconnects_once_on_eof() {
        let attempts = Cell::new(0);
        let connect = || {
            attempts.set(attempts.get() + 1);
            Ok(peer(&[(2, true), (3, true)]))
        };
        let mut slot = None;
        for id in [2, 3, 2] {
            assert_eq!(
                exchange::<_, u64>(
                    &mut slot,
                    "get_config",
                    serde_json::Value::Null,
                    true,
                    connect
                )
                .unwrap(),
                id
            );
        }
        assert_eq!(attempts.get(), 2);
    }
    #[test]
    fn business_errors_and_ambiguous_mutations_are_not_replayed() {
        let mut slot = None;
        let n = Cell::new(0);
        let r: Result<u64, _> = exchange(
            &mut slot,
            "get_config",
            serde_json::Value::Null,
            true,
            || {
                n.set(n.get() + 1);
                Ok(peer(&[(2, false)]))
            },
        );
        assert_eq!(r.unwrap_err(), "业务失败");
        assert_eq!(n.get(), 1);
        let r: Result<u64, _> = exchange(
            &mut slot,
            "clear_statistics",
            serde_json::Value::Null,
            false,
            || {
                n.set(n.get() + 1);
                Ok(peer(&[]))
            },
        );
        assert!(r.is_err());
        assert_eq!(n.get(), 2);
        assert!(slot.is_none());
    }
}
