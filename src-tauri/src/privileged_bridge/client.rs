#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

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
        let read_only = method.starts_with("get_")
            || method.starts_with("inspect_")
            || method == "analyze_custom_rules";
        let timeout = Duration::from_secs(
            if matches!(method, "update_filters" | "clear_filter_cache") {
                180
            } else {
                30
            },
        );
        let connect = || {
            let (stream, hello) = connect_and_hello()?;
            #[cfg(windows)]
            let mut stream = stream;
            if require_current_version && hello.service_version != EXPECTED_SERVICE_VERSION {
                return Err(format!(
                    "DNS 后台服务版本不一致：应用 {}，服务 {}。请安装或修复后台服务",
                    EXPECTED_SERVICE_VERSION, hello.service_version
                ));
            }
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
        };
        let dedicated_lane = match method {
            "update_filters" | "clear_filter_cache" => Some(&FILTERS),
            "diagnose_dns" | "run_dns_diagnostic" => Some(&DIAGNOSTICS),
            "get_protection_health" => Some(&HEALTH),
            _ => None,
        };
        if let Some(lane) = dedicated_lane {
            let mut slot = lane.lock().map_err(|_| "后台服务连接锁已损坏")?;
            exchange(&mut slot, method, params, read_only, connect)
        } else {
            exchange_pooled(&NORMAL_POOL, method, params, read_only, connect)
        }
    }
}

struct Connection<S> {
    stream: S,
    id: u64,
}
type Lane = std::sync::Mutex<Option<Connection<ServiceStream>>>;
const NORMAL_POOL_MAX_IDLE: usize = 6;
// 限制常规连接总并发上限，为健康探测、诊断、过滤更新及其他客户端留出服务端连接余量（macOS 上限 64）。
const NORMAL_POOL_MAX_ACTIVE: usize = 12;
const NORMAL_POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(30);

struct PoolState<S> {
    idle: Vec<Connection<S>>,
    active: usize,
}

/// 常规 RPC 有界并发连接池：仅在借出/归还时短持锁，IO 期间不持锁；
/// 通过 `max_active` 限制总在途连接数，防止并发积压耗尽服务端连接槽位。
struct ConnectionPool<S> {
    state: std::sync::Mutex<PoolState<S>>,
    available: std::sync::Condvar,
    max_idle: usize,
    max_active: usize,
    acquire_timeout: Duration,
}

struct PooledPermit<'a, S> {
    pool: &'a ConnectionPool<S>,
    slot: Option<Connection<S>>,
}

impl<S> Drop for PooledPermit<'_, S> {
    fn drop(&mut self) {
        let returned = self.slot.take();
        // 超出空闲上限的连接在锁外 drop，避免持锁期间执行关闭句柄系统调用。
        let overflow = if let Ok(mut state) = self.pool.state.lock() {
            state.active = state.active.saturating_sub(1);
            let overflow = match returned {
                Some(connection) if state.idle.len() < self.pool.max_idle => {
                    state.idle.push(connection);
                    None
                }
                other => other,
            };
            self.pool.available.notify_one();
            overflow
        } else {
            returned
        };
        drop(overflow);
    }
}

impl<S> ConnectionPool<S> {
    const fn new(max_idle: usize, max_active: usize, acquire_timeout: Duration) -> Self {
        Self {
            state: std::sync::Mutex::new(PoolState {
                idle: Vec::new(),
                active: 0,
            }),
            available: std::sync::Condvar::new(),
            max_idle,
            max_active,
            acquire_timeout,
        }
    }

    fn checkout(&self) -> Result<PooledPermit<'_, S>, String> {
        let deadline = Instant::now() + self.acquire_timeout;
        let mut state = self.state.lock().map_err(|_| "后台服务连接池锁已损坏")?;
        while state.active >= self.max_active {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("后台服务连接繁忙，等待可用连接超时".into());
            }
            let (next_state, wait_result) = self
                .available
                .wait_timeout(state, remaining)
                .map_err(|_| "后台服务连接池锁已损坏")?;
            state = next_state;
            if wait_result.timed_out() && state.active >= self.max_active {
                return Err("后台服务连接繁忙，等待可用连接超时".into());
            }
        }
        state.active += 1;
        let slot = state.idle.pop();
        Ok(PooledPermit { pool: self, slot })
    }
}

static NORMAL_POOL: ConnectionPool<ServiceStream> = ConnectionPool::new(
    NORMAL_POOL_MAX_IDLE,
    NORMAL_POOL_MAX_ACTIVE,
    NORMAL_POOL_ACQUIRE_TIMEOUT,
);
static FILTERS: Lane = Lane::new(None);
static DIAGNOSTICS: Lane = Lane::new(None);
static HEALTH: Lane = Lane::new(None);

fn exchange_pooled<S: std::io::Read + std::io::Write, R: DeserializeOwned>(
    pool: &ConnectionPool<S>,
    method: &str,
    params: serde_json::Value,
    read_only: bool,
    connect: impl FnMut() -> Result<S, String>,
) -> Result<R, String> {
    let mut permit = pool.checkout()?;
    exchange(&mut permit.slot, method, params, read_only, connect)
}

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

    #[test]
    fn pooled_calls_run_concurrently_reuse_idle_and_cap_pool_size() {
        use std::sync::{
            Arc, Barrier,
            atomic::{AtomicUsize, Ordering},
        };

        let pool = Arc::new(ConnectionPool::new(2, 3, Duration::from_secs(5)));
        let barrier = Arc::new(Barrier::new(3));
        let created = Arc::new(AtomicUsize::new(0));

        // 3 个并发调用如果串行加锁会在 barrier 上死锁；并发建连则能同时通过。
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let pool = Arc::clone(&pool);
                let barrier = Arc::clone(&barrier);
                let created = Arc::clone(&created);
                std::thread::spawn(move || {
                    exchange_pooled::<_, u64>(
                        &pool,
                        "get_config",
                        serde_json::Value::Null,
                        true,
                        || {
                            created.fetch_add(1, Ordering::AcqRel);
                            barrier.wait();
                            Ok(peer(&[(2, true), (3, true)]))
                        },
                    )
                    .unwrap()
                })
            })
            .collect();

        for handle in handles {
            assert_eq!(handle.join().unwrap(), 2);
        }
        assert_eq!(created.load(Ordering::Acquire), 3);
        // 超过 max_idle(2) 的第 3 条连接应被丢弃，池内最多保留 2 条空闲连接，且活跃计数归零。
        {
            let state = pool.state.lock().unwrap();
            assert_eq!(state.idle.len(), 2);
            assert_eq!(state.active, 0);
        }

        // 再次串行发起读请求应直接复用池内连接（id 递增为 3），不再新建连接。
        let reused: u64 =
            exchange_pooled(&pool, "get_status", serde_json::Value::Null, true, || {
                panic!("应直接复用空闲连接")
            })
            .unwrap();
        assert_eq!(reused, 3);
        assert_eq!(created.load(Ordering::Acquire), 3);
    }

    #[test]
    fn pool_enforces_max_active_timeout_and_releases_permits_on_failure() {
        use std::sync::{Arc, mpsc};

        let pool = Arc::new(ConnectionPool::new(1, 1, Duration::from_millis(80)));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();

        let holder_pool = Arc::clone(&pool);
        let holder = std::thread::spawn(move || {
            exchange_pooled::<_, u64>(
                &holder_pool,
                "get_config",
                serde_json::Value::Null,
                true,
                || {
                    entered_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                    Err("模拟建连失败".into())
                },
            )
        });

        entered_rx.recv().unwrap();
        // 唯一并发槽位被占用时，第二个调用应在超时后返回明确错误而非无限新建连接。
        let blocked: Result<u64, String> =
            exchange_pooled(&pool, "get_status", serde_json::Value::Null, true, || {
                panic!("超过 max_active 上限时不应建连")
            });
        assert!(blocked.unwrap_err().contains("超时"));

        release_tx.send(()).unwrap();
        assert_eq!(holder.join().unwrap().unwrap_err(), "模拟建连失败");
        assert_eq!(pool.state.lock().unwrap().active, 0);

        // 失败调用释放槽位后，后续请求应能立刻成功获得连接。
        let recovered: u64 =
            exchange_pooled(&pool, "get_status", serde_json::Value::Null, true, || {
                Ok(peer(&[(2, true)]))
            })
            .unwrap();
        assert_eq!(recovered, 2);
        assert_eq!(pool.state.lock().unwrap().active, 0);
    }
}
