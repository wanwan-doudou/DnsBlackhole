use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex, MutexGuard, OnceLock, TryLockError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use crate::config::{
    UpstreamMode, UpstreamServer, resolve_hostname_socket_addrs,
    resolve_hostname_socket_addrs_until,
};
use futures_util::StreamExt;
use hickory_net::{
    DnsHandle,
    client::Client,
    h2::HttpsClientStream,
    proto::op::{Edns, Message},
    quic::QuicClientStreamBuilder,
    runtime::TokioRuntimeProvider,
    tls::{client_config as hickory_tls_client_config, tls_client_connect},
    udp::UdpClientStream,
};
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE};

use super::{
    protocol::{
        MAX_DNS_PACKET_SIZE, extract_response_ips, response_is_truncated,
        validate_response_for_query,
    },
    stats::{DnsStats, current_second, record_upstream_task_queue_rejected},
    task_pool,
};

const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const UPSTREAM_FAILURE_BACKOFF_SECONDS: u64 = 30;
/// 连续失败达到阈值后才将上游置为退避，避免单个失效域名的权威超时
/// 在并行模式下把所有健康上游一并熔断 30 秒。
const UPSTREAM_FAILURE_THRESHOLD: usize = 3;
/// 地址解析失败后重新解析的最短间隔。解析很廉价，可以频繁重试。
const UPSTREAM_RESOLUTION_RETRY_INTERVAL_SECONDS: u64 = 1;
/// 全部上游都在退避时，整体放行一个半开探测的最短间隔。探测必须等满超时才知道
/// 结果，这个间隔直接决定故障期间有多少用户查询会被拖满超时。
const UPSTREAM_HALF_OPEN_PROBE_INTERVAL_SECONDS: u64 = 5;

/// 探测名额由所有上游共享。按上游各自计时会让每轮放行的探测数等于上游数量，
/// 故障期间几乎每个查询都能拿到名额并等满超时（实测一次 9 小时的上游中断里，
/// 每小时六千余次失败的平均等待稳定在 3.7 秒，退避形同虚设）。
static HALF_OPEN_PROBE_AFTER: AtomicU64 = AtomicU64::new(0);
/// 轮流由不同上游承担探测，避免始终探测同一个已经彻底不可用的上游。
static HALF_OPEN_PROBE_CURSOR: AtomicUsize = AtomicUsize::new(0);
static HICKORY_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
/// 探测节流是进程级单例，触碰它的测试需要串行执行。
#[cfg(test)]
pub(crate) static HALF_OPEN_PROBE_TEST_GUARD: Mutex<()> = Mutex::new(());
const DOH_CLIENT_POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const FASTEST_ADDR_CONNECT_TIMEOUT: Duration = Duration::from_millis(180);
const FASTEST_ADDR_MAX_IPS_PER_RESPONSE: usize = 8;
const FASTEST_ADDR_MAX_PROBES: usize = 32;
const FASTEST_ADDR_PROBE_WAIT: Duration = Duration::from_secs(1);
const MAX_PARALLEL_UPSTREAMS_PER_QUERY: usize = 8;
// 上游整体等待需要覆盖单次超时加上线程池排队的余量
const PARALLEL_RESULT_WAIT: Duration = Duration::from_secs(6);
const UDP_SOCKET_POOL_CAPACITY: usize = 8;
const PROBE_CACHE_TTL_SECONDS: u64 = 600;
const PROBE_CACHE_MAX_ENTRIES: usize = 4096;
const UPSTREAM_INIT_MAX_WORKERS: usize = 8;
const DNSBLACKHOLE_USER_AGENT: &str = concat!("DnsBlackhole/", env!("CARGO_PKG_VERSION"));

type HickoryClient = Client<TokioRuntimeProvider>;

#[derive(Clone)]
pub(crate) struct RuntimeUpstream {
    server: UpstreamServer,
    label: String,
    unhealthy_until: Arc<AtomicU64>,
    consecutive_failures: Arc<AtomicUsize>,
    bootstrap_servers: Arc<Vec<SocketAddr>>,
    resolution_retry_at: Arc<AtomicU64>,
    udp_state: Arc<Mutex<Option<UdpRuntimeState>>>,
    doh_client: Arc<Mutex<Option<reqwest::blocking::Client>>>,
    hickory_client: Arc<Mutex<Option<HickoryClient>>>,
    hickory_addresses: Arc<Mutex<Option<Vec<SocketAddr>>>>,
    dnssec_enabled: bool,
}

#[derive(Clone)]
struct UdpRuntimeState {
    addresses: Arc<Vec<SocketAddr>>,
    // 每个解析地址使用独立的已连接 UDP socket 池，避免不同地址之间误复用。
    socket_pools: Arc<Vec<Mutex<Vec<UdpSocket>>>>,
    next_address: Arc<AtomicUsize>,
}

#[derive(Clone)]
pub(crate) struct UpstreamForwardResponse {
    pub(crate) response: Vec<u8>,
    pub(crate) upstream: String,
    pub(crate) duration_ms: u64,
}

/// 一次转发内的上游字节累计。同一个查询可能打多台上游（失败重试、fallback、并行模式），
/// 这些都是真实发生的网络开销，统一累加后再归因到该查询。
///
/// 并行模式下晚于结果返回的分支不一定来得及计入，那部分会被低估；
/// 默认的负载均衡模式串行发起，计数是完整的。
///
/// 统计口径是 DNS 报文本身的长度，不含 TCP 长度前缀、TLS 握手与 HTTP 头等封装开销：
/// 那些字节在 reqwest / hickory 内部，拿不到也不稳定。
#[derive(Debug, Default)]
pub(crate) struct UpstreamTraffic {
    sent: AtomicU64,
    received: AtomicU64,
}

impl UpstreamTraffic {
    pub(crate) fn record_sent(&self, bytes: usize) {
        self.sent.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn record_received(&self, bytes: usize) {
        self.received.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> (u64, u64) {
        (
            self.sent.load(Ordering::Relaxed),
            self.received.load(Ordering::Relaxed),
        )
    }
}

struct IpLatencyProbe {
    response_index: usize,
    duration: Duration,
}

struct ParallelForwardBatch {
    receiver: mpsc::Receiver<Result<UpstreamForwardResponse, String>>,
    expected: usize,
    synchronous_fallback: Option<RuntimeUpstream>,
    control: Arc<ParallelRequestControl>,
}

struct ParallelRequestControl {
    deadline: Instant,
    cancelled: AtomicBool,
}

impl ParallelRequestControl {
    fn new(deadline: Instant) -> Self {
        Self {
            deadline,
            cancelled: AtomicBool::new(false),
        }
    }

    fn can_start(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && Instant::now() < self.deadline
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

#[cfg(test)]
pub(crate) fn build_runtime_upstreams(
    upstream_servers: Vec<UpstreamServer>,
    bootstrap_servers: &[SocketAddr],
) -> Vec<RuntimeUpstream> {
    build_runtime_upstreams_with_dnssec(upstream_servers, bootstrap_servers, false)
}

pub(crate) fn build_runtime_upstreams_with_dnssec(
    upstream_servers: Vec<UpstreamServer>,
    bootstrap_servers: &[SocketAddr],
    dnssec_enabled: bool,
) -> Vec<RuntimeUpstream> {
    let worker_count = thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .clamp(1, UPSTREAM_INIT_MAX_WORKERS);
    let mut servers = upstream_servers.into_iter();
    let mut initialized = Vec::new();
    loop {
        let batch = servers.by_ref().take(worker_count).collect::<Vec<_>>();
        if batch.is_empty() {
            break;
        }
        let mut batch = thread::scope(|scope| {
            batch
                .into_iter()
                .map(|server| {
                    scope.spawn(move || {
                        RuntimeUpstream::new_with_dnssec(server, bootstrap_servers, dnssec_enabled)
                    })
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|worker| worker.join().expect("上游初始化线程不应异常退出"))
                .collect::<Vec<_>>()
        });
        initialized.append(&mut batch);
    }
    initialized
}

impl RuntimeUpstream {
    #[cfg(test)]
    pub(crate) fn new(server: UpstreamServer, bootstrap_servers: &[SocketAddr]) -> Self {
        Self::new_with_dnssec(server, bootstrap_servers, false)
    }

    pub(crate) fn new_with_dnssec(
        server: UpstreamServer,
        bootstrap_servers: &[SocketAddr],
        dnssec_enabled: bool,
    ) -> Self {
        let label = format_upstream_server(&server);
        let initial_udp_state = (!dnssec_enabled)
            .then(|| resolve_udp_state(&server, bootstrap_servers).ok().flatten())
            .flatten();
        let initial_doh_client = match (&server, dnssec_enabled) {
            (UpstreamServer::Doh(url), false) => build_doh_client(url, bootstrap_servers).ok(),
            _ => None,
        };
        let uses_hickory = dnssec_enabled
            || matches!(
                server,
                UpstreamServer::Tls { .. } | UpstreamServer::Quic { .. }
            );
        let initial_hickory_addresses = uses_hickory
            .then(|| resolve_hickory_addresses_at_startup(&server, bootstrap_servers).ok())
            .flatten();
        let resolution_available = initial_hickory_addresses.is_some()
            || initial_udp_state.is_some()
            || initial_doh_client.is_some();
        let resolution_retry_at = if !resolution_available
            && matches!(
                server,
                UpstreamServer::UdpHostname { .. }
                    | UpstreamServer::Doh(_)
                    | UpstreamServer::Tls { .. }
                    | UpstreamServer::Quic { .. }
            ) {
            current_second().saturating_add(UPSTREAM_RESOLUTION_RETRY_INTERVAL_SECONDS)
        } else {
            0
        };

        Self {
            server,
            label,
            unhealthy_until: Arc::new(AtomicU64::new(0)),
            consecutive_failures: Arc::new(AtomicUsize::new(0)),
            bootstrap_servers: Arc::new(bootstrap_servers.to_vec()),
            resolution_retry_at: Arc::new(AtomicU64::new(resolution_retry_at)),
            udp_state: Arc::new(Mutex::new(initial_udp_state)),
            doh_client: Arc::new(Mutex::new(initial_doh_client)),
            hickory_client: Arc::new(Mutex::new(None)),
            hickory_addresses: Arc::new(Mutex::new(initial_hickory_addresses)),
            dnssec_enabled,
        }
    }

    pub(crate) fn label(&self) -> &str {
        &self.label
    }
}

fn resolve_udp_state(
    server: &UpstreamServer,
    bootstrap_servers: &[SocketAddr],
) -> Result<Option<UdpRuntimeState>, String> {
    let addresses = match server {
        UpstreamServer::Udp(addr) => vec![*addr],
        UpstreamServer::UdpHostname { hostname, port } => {
            resolve_hostname_socket_addrs(hostname, *port, bootstrap_servers)?
        }
        UpstreamServer::Doh(_) | UpstreamServer::Tls { .. } | UpstreamServer::Quic { .. } => {
            return Ok(None);
        }
    };
    Ok(Some(build_udp_runtime_state(addresses)))
}

fn resolve_udp_state_until(
    server: &UpstreamServer,
    bootstrap_servers: &[SocketAddr],
    deadline: Instant,
) -> Result<Option<UdpRuntimeState>, String> {
    let addresses = match server {
        UpstreamServer::Udp(addr) => vec![*addr],
        UpstreamServer::UdpHostname { hostname, port } => {
            resolve_hostname_socket_addrs_until(hostname, *port, bootstrap_servers, deadline)?
        }
        UpstreamServer::Doh(_) | UpstreamServer::Tls { .. } | UpstreamServer::Quic { .. } => {
            return Ok(None);
        }
    };
    Ok(Some(build_udp_runtime_state(addresses)))
}

fn build_udp_runtime_state(addresses: Vec<SocketAddr>) -> UdpRuntimeState {
    let socket_pools = (0..addresses.len())
        .map(|_| Mutex::new(Vec::new()))
        .collect::<Vec<_>>();
    UdpRuntimeState {
        addresses: Arc::new(addresses),
        socket_pools: Arc::new(socket_pools),
        next_address: Arc::new(AtomicUsize::new(0)),
    }
}

fn build_doh_client(
    url: &str,
    bootstrap_servers: &[SocketAddr],
) -> Result<reqwest::blocking::Client, String> {
    build_doh_client_with_resolver(url, |hostname, port| {
        resolve_hostname_socket_addrs(hostname, port, bootstrap_servers)
    })
}

fn build_doh_client_until(
    url: &str,
    bootstrap_servers: &[SocketAddr],
    deadline: Instant,
) -> Result<reqwest::blocking::Client, String> {
    build_doh_client_with_resolver(url, |hostname, port| {
        resolve_hostname_socket_addrs_until(hostname, port, bootstrap_servers, deadline)
    })
}

fn build_doh_client_with_resolver(
    url: &str,
    resolve_hostname: impl FnOnce(&str, u16) -> Result<Vec<SocketAddr>, String>,
) -> Result<reqwest::blocking::Client, String> {
    let parsed = reqwest::Url::parse(url).map_err(|e| format!("DoH 地址无效：{e}"))?;
    let hostname = parsed
        .host_str()
        .ok_or_else(|| "DoH 地址缺少主机名".to_string())?;
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "DoH 地址缺少有效端口".to_string())?;
    // DoH 上游必须直连，严禁自动继承系统/环境变量代理（如 Clash 127.0.0.1:7897），
    // 否则本机 DNS 流量会误入代理甚至形成解析回环。
    let mut builder = reqwest::blocking::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(UPSTREAM_TIMEOUT)
        .connect_timeout(UPSTREAM_TIMEOUT)
        .pool_idle_timeout(Some(DOH_CLIENT_POOL_IDLE_TIMEOUT))
        .pool_max_idle_per_host(2)
        .user_agent(DNSBLACKHOLE_USER_AGENT);

    if hostname.parse::<IpAddr>().is_err() {
        let addrs = resolve_hostname(hostname, port)?;
        builder = builder.resolve_to_addrs(hostname, &addrs);
    }

    builder
        .build()
        .map_err(|e| format!("创建 DoH 客户端失败：{e}"))
}

fn current_udp_state(
    upstream: &RuntimeUpstream,
    deadline: Instant,
) -> Result<UdpRuntimeState, String> {
    {
        let current = lock_until(&upstream.udp_state, deadline, "读取上游 DNS 地址状态失败")?;
        ensure_resolution_retry_due(upstream)?;
        if let Some(state) = current.clone() {
            return Ok(state);
        }
    }

    let state = resolve_udp_state_until(&upstream.server, &upstream.bootstrap_servers, deadline)?
        .ok_or_else(|| "上游 DNS 没有可用地址".to_string())?;
    remaining_upstream_timeout(deadline)?;
    let mut current = lock_until(&upstream.udp_state, deadline, "更新上游 DNS 地址状态失败")?;
    if let Some(current) = current.clone() {
        return Ok(current);
    }
    ensure_resolution_retry_due(upstream)?;
    upstream.resolution_retry_at.store(0, Ordering::Relaxed);
    *current = Some(state.clone());
    Ok(state)
}

fn current_doh_client(
    upstream: &RuntimeUpstream,
    url: &str,
    deadline: Instant,
) -> Result<reqwest::blocking::Client, String> {
    {
        let current = lock_until(&upstream.doh_client, deadline, "读取 DoH 客户端状态失败")?;
        ensure_resolution_retry_due(upstream)?;
        if let Some(client) = current.clone() {
            return Ok(client);
        }
    }

    let client = build_doh_client_until(url, &upstream.bootstrap_servers, deadline)?;
    remaining_upstream_timeout(deadline)?;
    let mut current = lock_until(&upstream.doh_client, deadline, "更新 DoH 客户端状态失败")?;
    if let Some(current) = current.clone() {
        return Ok(current);
    }
    ensure_resolution_retry_due(upstream)?;
    upstream.resolution_retry_at.store(0, Ordering::Relaxed);
    *current = Some(client.clone());
    Ok(client)
}

fn hickory_runtime() -> Result<&'static tokio::runtime::Runtime, String> {
    if let Some(runtime) = HICKORY_RUNTIME.get() {
        return Ok(runtime);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("dns-secure-upstream")
        .enable_all()
        .build()
        .map_err(|error| format!("创建加密 DNS 运行时失败：{error}"))?;
    let _ = HICKORY_RUNTIME.set(runtime);
    HICKORY_RUNTIME
        .get()
        .ok_or_else(|| "创建加密 DNS 运行时失败".to_string())
}

fn encrypted_address_attempt_timeout(remaining: Duration, attempts_left: usize) -> Duration {
    if attempts_left <= 1 {
        return remaining;
    }
    remaining / u32::try_from(attempts_left).unwrap_or(u32::MAX)
}

fn current_hickory_client(
    upstream: &RuntimeUpstream,
    deadline: Instant,
) -> Result<HickoryClient, String> {
    {
        let current = lock_until(
            &upstream.hickory_client,
            deadline,
            "读取加密 DNS 客户端状态失败",
        )?;
        ensure_resolution_retry_due(upstream)?;
        if let Some(client) = current.clone() {
            return Ok(client);
        }
    }

    let addresses = current_hickory_addresses(upstream, deadline)?;
    let runtime = hickory_runtime()?;
    let mut last_error = None;
    let address_count = addresses.len();
    for (index, address) in addresses.into_iter().enumerate() {
        let remaining = remaining_upstream_timeout(deadline)?;
        let attempt_timeout = encrypted_address_attempt_timeout(remaining, address_count - index);
        let result = runtime.block_on(async {
            tokio::time::timeout(
                attempt_timeout,
                build_hickory_client(&upstream.server, address),
            )
            .await
        });
        match result {
            Ok(Ok(client)) => {
                let mut current = lock_until(
                    &upstream.hickory_client,
                    deadline,
                    "更新加密 DNS 客户端状态失败",
                )?;
                if let Some(current) = current.clone() {
                    return Ok(current);
                }
                upstream.resolution_retry_at.store(0, Ordering::Relaxed);
                *current = Some(client.clone());
                return Ok(client);
            }
            Ok(Err(error)) => last_error = Some(format!("{address}：{error}")),
            Err(_) => last_error = Some(format!("连接 {address} 超时")),
        }
    }
    Err(last_error.unwrap_or_else(|| "加密 DNS 上游没有可用地址".to_string()))
}

fn current_hickory_addresses(
    upstream: &RuntimeUpstream,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, String> {
    {
        let current = lock_until(
            &upstream.hickory_addresses,
            deadline,
            "读取加密 DNS 地址状态失败",
        )?;
        if let Some(addresses) = current.clone() {
            return Ok(addresses);
        }
    }
    let addresses = resolve_hickory_addresses(upstream, deadline)?;
    let mut current = lock_until(
        &upstream.hickory_addresses,
        deadline,
        "更新加密 DNS 地址状态失败",
    )?;
    if let Some(current) = current.clone() {
        return Ok(current);
    }
    *current = Some(addresses.clone());
    Ok(addresses)
}

fn resolve_hickory_addresses_at_startup(
    server: &UpstreamServer,
    bootstrap_servers: &[SocketAddr],
) -> Result<Vec<SocketAddr>, String> {
    match server {
        UpstreamServer::Udp(address) => Ok(vec![*address]),
        UpstreamServer::UdpHostname { hostname, port }
        | UpstreamServer::Tls { hostname, port }
        | UpstreamServer::Quic { hostname, port } => {
            resolve_hostname_socket_addrs(hostname, *port, bootstrap_servers)
        }
        UpstreamServer::Doh(url) => {
            let parsed =
                reqwest::Url::parse(url).map_err(|error| format!("DoH 地址无效：{error}"))?;
            let hostname = parsed
                .host_str()
                .ok_or_else(|| "DoH 地址缺少主机名".to_string())?;
            let port = parsed
                .port_or_known_default()
                .ok_or_else(|| "DoH 地址缺少有效端口".to_string())?;
            if let Ok(ip) = hostname.parse::<IpAddr>() {
                Ok(vec![SocketAddr::new(ip, port)])
            } else {
                resolve_hostname_socket_addrs(hostname, port, bootstrap_servers)
            }
        }
    }
}

fn resolve_hickory_addresses(
    upstream: &RuntimeUpstream,
    deadline: Instant,
) -> Result<Vec<SocketAddr>, String> {
    match &upstream.server {
        UpstreamServer::Udp(address) => Ok(vec![*address]),
        UpstreamServer::UdpHostname { hostname, port }
        | UpstreamServer::Tls { hostname, port }
        | UpstreamServer::Quic { hostname, port } => resolve_hostname_socket_addrs_until(
            hostname,
            *port,
            &upstream.bootstrap_servers,
            deadline,
        ),
        UpstreamServer::Doh(url) => {
            let parsed =
                reqwest::Url::parse(url).map_err(|error| format!("DoH 地址无效：{error}"))?;
            if parsed.scheme() != "https" {
                return Err("启用 DNSSEC 时不支持不安全的 HTTP DoH 上游".into());
            }
            let hostname = parsed
                .host_str()
                .ok_or_else(|| "DoH 地址缺少主机名".to_string())?;
            let port = parsed
                .port_or_known_default()
                .ok_or_else(|| "DoH 地址缺少有效端口".to_string())?;
            if let Ok(ip) = hostname.parse::<IpAddr>() {
                Ok(vec![SocketAddr::new(ip, port)])
            } else {
                resolve_hostname_socket_addrs_until(
                    hostname,
                    port,
                    &upstream.bootstrap_servers,
                    deadline,
                )
            }
        }
    }
}

async fn build_hickory_client(
    server: &UpstreamServer,
    address: SocketAddr,
) -> Result<HickoryClient, String> {
    let provider = TokioRuntimeProvider::new();
    let client = match server {
        UpstreamServer::Udp(_) | UpstreamServer::UdpHostname { .. } => {
            let connect = UdpClientStream::builder(address, provider)
                .with_timeout(Some(UPSTREAM_TIMEOUT))
                .build();
            let (client, background) = HickoryClient::from_sender(connect);
            let _background = tokio::spawn(background);
            client
        }
        UpstreamServer::Doh(url) => {
            let parsed =
                reqwest::Url::parse(url).map_err(|error| format!("DoH 地址无效：{error}"))?;
            let hostname = parsed
                .host_str()
                .ok_or_else(|| "DoH 地址缺少主机名".to_string())?;
            let mut endpoint = parsed.path().to_string();
            if let Some(query) = parsed.query() {
                endpoint.push('?');
                endpoint.push_str(query);
            }
            let connect = HttpsClientStream::builder(
                Arc::new(
                    hickory_tls_client_config()
                        .map_err(|error| format!("创建 DoH TLS 配置失败：{error}"))?,
                ),
                provider,
            )
            .build(address, hostname.into(), endpoint.into());
            let stream = connect
                .await
                .map_err(|error| format!("创建 DoH 客户端失败：{error}"))?;
            let (client, background) = HickoryClient::from_sender(stream);
            let _background = tokio::spawn(background);
            client
        }
        UpstreamServer::Tls { hostname, .. } => {
            let server_name = hostname
                .clone()
                .try_into()
                .map_err(|error| format!("DoT 主机名无效：{error}"))?;
            let (stream, sender) = tls_client_connect(
                address,
                server_name,
                Arc::new(
                    hickory_tls_client_config()
                        .map_err(|error| format!("创建 DoT TLS 配置失败：{error}"))?,
                ),
                provider,
            );
            let stream = stream
                .await
                .map_err(|error| format!("创建 DoT 客户端失败：{error}"))?;
            let (client, background) =
                HickoryClient::with_timeout(stream, sender, UPSTREAM_TIMEOUT);
            let _background = tokio::spawn(background);
            client
        }
        UpstreamServer::Quic { hostname, .. } => {
            let stream = QuicClientStreamBuilder::default()
                .build(address, hostname.clone().into())
                .await
                .map_err(|error| format!("创建 DoQ 客户端失败：{error}"))?;
            let (client, background) = HickoryClient::from_sender(stream);
            let _background = tokio::spawn(background);
            client
        }
    };
    Ok(client)
}

fn forward_hickory(
    query: &[u8],
    upstream: &RuntimeUpstream,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let query_id = query
        .get(..2)
        .ok_or_else(|| "DNS 查询报文过短".to_string())?
        .try_into()
        .map(u16::from_be_bytes)
        .map_err(|_| "DNS 查询报文过短".to_string())?;
    let mut message =
        Message::from_vec(query).map_err(|error| format!("DNS 查询报文无效：{error}"))?;
    if upstream.dnssec_enabled {
        message
            .edns
            .get_or_insert_with(Edns::new)
            .set_dnssec_ok(true);
        message.metadata.authentic_data = true;
        message.metadata.checking_disabled = false;
    }
    let client = current_hickory_client(upstream, deadline)?;
    let remaining = remaining_upstream_timeout(deadline)?;
    let runtime = hickory_runtime()?;
    let response = runtime
        .block_on(async {
            tokio::time::timeout(remaining, async move {
                client
                    .send(message.into())
                    .next()
                    .await
                    .ok_or_else(|| "上游未返回 DNS 响应".to_string())?
                    .map_err(|error| format!("DNS 查询失败：{error}"))
            })
            .await
        })
        .map_err(|_| "加密 DNS 查询超时".to_string())??;
    let mut response = response
        .to_vec()
        .map_err(|error| format!("编码 DNS 响应失败：{error}"))?;
    if response.len() >= 2 {
        response[..2].copy_from_slice(&query_id.to_be_bytes());
    }
    Ok(response)
}

fn lock_until<'a, T>(
    mutex: &'a Mutex<T>,
    deadline: Instant,
    poisoned_error: &str,
) -> Result<MutexGuard<'a, T>, String> {
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => return Err(poisoned_error.to_string()),
            Err(TryLockError::WouldBlock) => {
                let remaining = remaining_upstream_timeout(deadline)?;
                thread::sleep(remaining.min(Duration::from_millis(1)));
            }
        }
    }
}

fn ensure_resolution_retry_due(upstream: &RuntimeUpstream) -> Result<(), String> {
    let now = current_second();
    let retry_at = upstream.resolution_retry_at.load(Ordering::Relaxed);
    if retry_at > now {
        return Err(format!("上游 {} 暂不可用，稍后重新解析", upstream.label));
    }
    Ok(())
}

fn invalidate_resolved_endpoint(upstream: &RuntimeUpstream) {
    if let Ok(mut client) = upstream.hickory_client.lock() {
        *client = None;
    }
    if let Ok(mut addresses) = upstream.hickory_addresses.lock() {
        *addresses = None;
    }
    match &upstream.server {
        UpstreamServer::UdpHostname { .. } => {
            upstream.resolution_retry_at.store(
                current_second().saturating_add(UPSTREAM_RESOLUTION_RETRY_INTERVAL_SECONDS),
                Ordering::Relaxed,
            );
            if let Ok(mut state) = upstream.udp_state.lock() {
                *state = None;
            }
        }
        UpstreamServer::Doh(_) | UpstreamServer::Tls { .. } | UpstreamServer::Quic { .. } => {
            upstream.resolution_retry_at.store(
                current_second().saturating_add(UPSTREAM_RESOLUTION_RETRY_INTERVAL_SECONDS),
                Ordering::Relaxed,
            );
            if let Ok(mut client) = upstream.doh_client.lock() {
                *client = None;
            }
        }
        UpstreamServer::Udp(_) => {}
    }
}

pub(crate) fn forward_query(
    query: &[u8],
    upstream_servers: &[RuntimeUpstream],
    mode: &UpstreamMode,
    next_upstream: &AtomicUsize,
    deadline: Instant,
    stats: &Arc<Mutex<DnsStats>>,
    traffic: &Arc<UpstreamTraffic>,
) -> Result<UpstreamForwardResponse, String> {
    match mode {
        UpstreamMode::LoadBalance => {
            forward_load_balanced(query, upstream_servers, next_upstream, deadline, traffic)
        }
        UpstreamMode::ParallelRequests => forward_parallel(
            query,
            upstream_servers,
            next_upstream,
            deadline,
            Some(stats),
            traffic,
        ),
        UpstreamMode::FastestAddr => {
            forward_fastest_addr(query, upstream_servers, deadline, Some(stats), traffic)
        }
    }
}

fn forward_load_balanced(
    query: &[u8],
    upstream_servers: &[RuntimeUpstream],
    next_upstream: &AtomicUsize,
    deadline: Instant,
    traffic: &Arc<UpstreamTraffic>,
) -> Result<UpstreamForwardResponse, String> {
    let mut last_error = None;
    let server_count = upstream_servers.len();

    if server_count == 0 {
        return Err("没有可用的上游 DNS".into());
    }

    let start = next_upstream.fetch_add(1, Ordering::Relaxed) % server_count;
    for upstream in select_available_upstreams(upstream_servers, start, usize::MAX) {
        if Instant::now() >= deadline {
            break;
        }
        match forward_to_upstream(query, &upstream, deadline, traffic) {
            Ok(response) => return Ok(response),
            Err(error) => last_error = Some(error),
        }
    }

    Err(last_error.unwrap_or_else(|| "所有上游 DNS 暂不可用".into()))
}

fn forward_parallel(
    query: &[u8],
    upstream_servers: &[RuntimeUpstream],
    next_upstream: &AtomicUsize,
    query_deadline: Instant,
    stats: Option<&Arc<Mutex<DnsStats>>>,
    traffic: &Arc<UpstreamTraffic>,
) -> Result<UpstreamForwardResponse, String> {
    if upstream_servers.is_empty() {
        return Err("没有可用的上游 DNS".into());
    }
    let start = next_upstream.fetch_add(1, Ordering::Relaxed) % upstream_servers.len();
    let selected_upstreams = select_parallel_upstreams(upstream_servers, start);
    if selected_upstreams.is_empty() {
        return Err("所有上游 DNS 暂不可用".into());
    }

    let deadline = (Instant::now() + PARALLEL_RESULT_WAIT).min(query_deadline);
    let batch = spawn_parallel_forwards(query, selected_upstreams, deadline, true, stats, traffic);
    let mut last_error = None;

    // 队列满时立即在当前线程执行一个兜底；其他已提交任务仍在并行运行。
    // 不能等到批次 deadline 后再执行，否则会在最拥塞时额外增加一个网络超时。
    if let Some(upstream) = batch.synchronous_fallback.as_ref() {
        match forward_to_upstream(query, upstream, deadline, traffic) {
            Ok(response) => {
                batch.control.cancel();
                return Ok(response);
            }
            Err(error) => last_error = Some(error),
        }
    }

    if batch.expected == 0 {
        batch.control.cancel();
        return Err(last_error.unwrap_or_else(|| "并发任务队列已满".to_string()));
    }

    for _ in 0..batch.expected {
        match recv_until(&batch.receiver, deadline) {
            Some(Ok(response)) => {
                batch.control.cancel();
                return Ok(response);
            }
            Some(Err(error)) => last_error = Some(error),
            None => break,
        }
    }

    // 调用方不再等待后，尚未开始的同组任务应直接丢弃，避免网络异常时积压旧请求。
    batch.control.cancel();
    Err(last_error.unwrap_or_else(|| "并行请求上游 DNS 超时".into()))
}

fn forward_fastest_addr(
    query: &[u8],
    upstream_servers: &[RuntimeUpstream],
    query_deadline: Instant,
    stats: Option<&Arc<Mutex<DnsStats>>>,
    traffic: &Arc<UpstreamTraffic>,
) -> Result<UpstreamForwardResponse, String> {
    let selected_upstreams = select_parallel_upstreams(upstream_servers, 0);
    if selected_upstreams.is_empty() {
        return Err(if upstream_servers.is_empty() {
            "没有可用的上游 DNS".into()
        } else {
            "所有上游 DNS 暂不可用".into()
        });
    }

    let deadline = (Instant::now() + PARALLEL_RESULT_WAIT).min(query_deadline);
    let batch = spawn_parallel_forwards(query, selected_upstreams, deadline, false, stats, traffic);
    let mut responses = Vec::new();
    let mut last_error = None;
    if let Some(upstream) = batch.synchronous_fallback.as_ref() {
        match forward_to_upstream(query, upstream, deadline, traffic) {
            Ok(response) => responses.push(response),
            Err(error) => last_error = Some(error),
        }
    }
    for _ in 0..batch.expected {
        match recv_until(&batch.receiver, deadline) {
            Some(Ok(response)) => responses.push(response),
            Some(Err(error)) => last_error = Some(error),
            None => break,
        }
    }
    batch.control.cancel();

    if responses.is_empty() {
        return Err(last_error.unwrap_or_else(|| {
            if batch.expected == 0 {
                "并发任务队列已满".into()
            } else {
                "并行请求上游 DNS 超时".into()
            }
        }));
    }

    if let Some(index) = fastest_response_index(&responses, deadline, stats) {
        return Ok(responses.swap_remove(index));
    }

    Ok(responses.remove(0))
}

fn spawn_parallel_forwards(
    query: &[u8],
    selected_upstreams: Vec<RuntimeUpstream>,
    deadline: Instant,
    cancel_on_success: bool,
    stats: Option<&Arc<Mutex<DnsStats>>>,
    traffic: &Arc<UpstreamTraffic>,
) -> ParallelForwardBatch {
    let (sender, receiver) = mpsc::channel();
    let query = Arc::new(query.to_vec());
    let control = Arc::new(ParallelRequestControl::new(deadline));
    let mut scheduled = 0;
    let mut synchronous_fallback = None;
    for upstream in selected_upstreams {
        match spawn_parallel_forward_task(
            &query,
            upstream,
            &sender,
            &control,
            cancel_on_success,
            stats,
            traffic,
        ) {
            Ok(()) => scheduled += 1,
            Err(upstream) => {
                synchronous_fallback = Some(*upstream);
                break;
            }
        }
    }
    ParallelForwardBatch {
        receiver,
        expected: scheduled,
        synchronous_fallback,
        control,
    }
}

fn spawn_parallel_forward_task(
    query: &Arc<Vec<u8>>,
    upstream: RuntimeUpstream,
    sender: &mpsc::Sender<Result<UpstreamForwardResponse, String>>,
    control: &Arc<ParallelRequestControl>,
    cancel_on_success: bool,
    stats: Option<&Arc<Mutex<DnsStats>>>,
    traffic: &Arc<UpstreamTraffic>,
) -> Result<(), Box<RuntimeUpstream>> {
    let fallback = upstream.clone();
    let sender = sender.clone();
    let query = Arc::clone(query);
    let task_control = Arc::clone(control);
    let task_traffic = Arc::clone(traffic);
    if task_pool::spawn_task(move || {
        if !task_control.can_start() {
            return;
        }
        let result = forward_to_upstream(
            query.as_ref().as_slice(),
            &upstream,
            task_control.deadline,
            &task_traffic,
        );
        if cancel_on_success && result.is_ok() {
            task_control.cancel();
        }
        let _ = sender.send(result);
    }) {
        Ok(())
    } else {
        if let Some(stats) = stats {
            record_upstream_task_queue_rejected(stats);
        }
        Err(Box::new(fallback))
    }
}

fn recv_until<T>(receiver: &mpsc::Receiver<T>, deadline: Instant) -> Option<T> {
    match receiver.try_recv() {
        Ok(value) => return Some(value),
        Err(mpsc::TryRecvError::Disconnected) => return None,
        Err(mpsc::TryRecvError::Empty) => {}
    }
    let remaining = deadline.checked_duration_since(Instant::now())?;
    receiver.recv_timeout(remaining).ok()
}

fn select_parallel_upstreams(
    upstream_servers: &[RuntimeUpstream],
    start: usize,
) -> Vec<RuntimeUpstream> {
    select_available_upstreams(upstream_servers, start, MAX_PARALLEL_UPSTREAMS_PER_QUERY)
}

fn select_available_upstreams(
    upstream_servers: &[RuntimeUpstream],
    start: usize,
    limit: usize,
) -> Vec<RuntimeUpstream> {
    if upstream_servers.is_empty() {
        return Vec::new();
    }
    let now = current_second();
    let healthy = (0..upstream_servers.len())
        .map(|offset| &upstream_servers[(start + offset) % upstream_servers.len()])
        .filter(|upstream| !is_upstream_temporarily_unhealthy(upstream, now))
        .take(limit)
        .cloned()
        .collect::<Vec<_>>();
    if !healthy.is_empty() {
        return healthy;
    }

    // 全部上游都在退避时，整体只放行一个半开探测，并在上游之间轮转。
    // 探测要等满超时才知道结果，所以名额必须全局共享：否则每个上游各放行一个，
    // 故障期间几乎每个查询都会被拖满超时，退避等于没有生效。
    // 拿不到名额的查询立刻返回“所有上游 DNS 暂不可用”，不再空等。
    if !try_claim_half_open_probe(now) {
        return Vec::new();
    }
    // 正常请求的 start 自身也会随每次查询递增，不能再与探测游标叠加，
    // 否则固定查询频率下两个游标可能形成步长公因数，永久跳过部分上游。
    let index = HALF_OPEN_PROBE_CURSOR.fetch_add(1, Ordering::Relaxed) % upstream_servers.len();
    vec![upstream_servers[index].clone()]
}

fn try_claim_half_open_probe(now: u64) -> bool {
    let next_probe = now.saturating_add(UPSTREAM_HALF_OPEN_PROBE_INTERVAL_SECONDS);
    let mut probe_after = HALF_OPEN_PROBE_AFTER.load(Ordering::Acquire);
    loop {
        if probe_after > now {
            return false;
        }
        match HALF_OPEN_PROBE_AFTER.compare_exchange_weak(
            probe_after,
            next_probe,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return true,
            Err(current) => probe_after = current,
        }
    }
}

/// 上游恢复后立刻清掉探测节流，让下一次故障能第一时间探测。
fn reset_half_open_probe() {
    HALF_OPEN_PROBE_AFTER.store(0, Ordering::Release);
}

fn fastest_response_index(
    responses: &[UpstreamForwardResponse],
    query_deadline: Instant,
    stats: Option<&Arc<Mutex<DnsStats>>>,
) -> Option<usize> {
    let candidates = responses
        .iter()
        .enumerate()
        .flat_map(|(index, response)| {
            extract_response_ips(&response.response)
                .into_iter()
                .filter(|ip| is_probe_allowed(*ip))
                .take(FASTEST_ADDR_MAX_IPS_PER_RESPONSE)
                .map(move |ip| (index, ip))
        })
        .take(FASTEST_ADDR_MAX_PROBES)
        .collect::<Vec<_>>();

    if candidates.is_empty() {
        return None;
    }

    // 先用缓存的拨测结果，只有未知 IP 才真正发起 TCP 探测
    let now = current_second();
    let mut best: Option<IpLatencyProbe> = None;
    let mut pending = Vec::new();
    for (response_index, ip) in candidates {
        match cached_probe_duration(ip, now) {
            Some(Some(duration)) => update_best_probe(
                &mut best,
                IpLatencyProbe {
                    response_index,
                    duration,
                },
            ),
            Some(None) => {}
            None => pending.push((response_index, ip)),
        }
    }

    if !pending.is_empty() && Instant::now() < query_deadline {
        let mut expected = 0;
        let (sender, receiver) = mpsc::channel();
        for (response_index, ip) in pending {
            let sender = sender.clone();
            if task_pool::spawn_task(move || {
                let duration = measure_ip_latency(ip);
                store_probe_duration(ip, duration);
                if let Some(duration) = duration {
                    let _ = sender.send(IpLatencyProbe {
                        response_index,
                        duration,
                    });
                }
            }) {
                expected += 1;
            } else if let Some(stats) = stats {
                record_upstream_task_queue_rejected(stats);
            }
        }
        drop(sender);

        let deadline = (Instant::now() + FASTEST_ADDR_PROBE_WAIT).min(query_deadline);
        for _ in 0..expected {
            match recv_until(&receiver, deadline) {
                Some(probe) => update_best_probe(&mut best, probe),
                None => break,
            }
        }
    }

    best.map(|probe| probe.response_index)
}

fn update_best_probe(best: &mut Option<IpLatencyProbe>, probe: IpLatencyProbe) {
    if best
        .as_ref()
        .is_none_or(|current| probe.duration < current.duration)
    {
        *best = Some(probe);
    }
}

struct ProbeCacheEntry {
    duration: Option<Duration>,
    expires_at: u64,
}

static PROBE_CACHE: OnceLock<Mutex<HashMap<IpAddr, ProbeCacheEntry>>> = OnceLock::new();

fn probe_cache() -> &'static Mutex<HashMap<IpAddr, ProbeCacheEntry>> {
    PROBE_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 返回 None 表示缓存未命中；Some(None) 表示缓存了一次拨测失败。
fn cached_probe_duration(ip: IpAddr, now: u64) -> Option<Option<Duration>> {
    let cache = probe_cache().lock().ok()?;
    let entry = cache.get(&ip)?;
    if entry.expires_at <= now {
        return None;
    }
    Some(entry.duration)
}

fn store_probe_duration(ip: IpAddr, duration: Option<Duration>) {
    let Ok(mut cache) = probe_cache().lock() else {
        return;
    };
    let now = current_second();
    if cache.len() >= PROBE_CACHE_MAX_ENTRIES {
        cache.retain(|_, entry| entry.expires_at > now);
        if cache.len() >= PROBE_CACHE_MAX_ENTRIES {
            cache.clear();
        }
    }
    cache.insert(
        ip,
        ProbeCacheEntry {
            duration,
            expires_at: now.saturating_add(PROBE_CACHE_TTL_SECONDS),
        },
    );
}

fn measure_ip_latency(ip: IpAddr) -> Option<Duration> {
    [443, 80]
        .into_iter()
        .filter_map(|port| {
            let addr = SocketAddr::new(ip, port);
            let start = Instant::now();
            TcpStream::connect_timeout(&addr, FASTEST_ADDR_CONNECT_TIMEOUT)
                .ok()
                .map(|_| start.elapsed())
        })
        .min()
}

fn is_probe_allowed(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !matches!(
                (a, b, c),
                (0, _, _)
                    | (10, _, _)
                    | (100, 64..=127, _)
                    | (127, _, _)
                    | (169, 254, _)
                    | (172, 16..=31, _)
                    | (192, 0, 0)
                    | (192, 0, 2)
                    | (192, 168, _)
                    | (198, 18..=19, _)
                    | (198, 51, 100)
                    | (203, 0, 113)
                    | (224..=255, _, _)
            )
        }
        IpAddr::V6(ip) => {
            if let Some(ipv4) = ip.to_ipv4_mapped() {
                return is_probe_allowed(IpAddr::V4(ipv4));
            }
            let segments = ip.segments();
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && segments[..6] != [0; 6]
                && segments[0] & 0xfe00 != 0xfc00
                && segments[0] & 0xffc0 != 0xfe80
                && segments[0] & 0xffc0 != 0xfec0
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}

fn forward_to_upstream(
    query: &[u8],
    upstream: &RuntimeUpstream,
    deadline: Instant,
    traffic: &UpstreamTraffic,
) -> Result<UpstreamForwardResponse, String> {
    remaining_upstream_timeout(deadline)?;
    let started = Instant::now();
    // 超时检查通过就意味着这次查询会真的发出去，失败分支的上行字节同样要计入。
    traffic.record_sent(query.len());
    let response = if upstream.dnssec_enabled
        || matches!(
            upstream.server,
            UpstreamServer::Tls { .. } | UpstreamServer::Quic { .. }
        ) {
        forward_hickory(query, upstream, deadline)
    } else {
        match &upstream.server {
            UpstreamServer::Udp(_) | UpstreamServer::UdpHostname { .. } => {
                current_udp_state(upstream, deadline).and_then(|state| {
                    forward_udp_addresses(
                        query,
                        &state.addresses,
                        &state.socket_pools,
                        &state.next_address,
                        deadline,
                    )
                })
            }
            UpstreamServer::Doh(url) => current_doh_client(upstream, url, deadline)
                .and_then(|client| forward_doh(query, url, &client, deadline)),
            UpstreamServer::Tls { .. } | UpstreamServer::Quic { .. } => unreachable!(),
        }
    };
    let response = match response {
        Ok(response) => {
            // 响应无效或 DNSSEC 失败时这些字节同样已经过网，先计入再判断。
            traffic.record_received(response.len());
            if let Err(error) = validate_response_for_query(query, &response) {
                record_upstream_failure(upstream, false);
                return Err(format!("上游 {} 响应无效：{error}", upstream.label));
            }
            if upstream.dnssec_enabled && response.get(3).is_some_and(|flags| flags & 0x0f == 2) {
                record_upstream_failure(upstream, false);
                return Err(format!(
                    "上游 {} 的 DNSSEC 验证失败（SERVFAIL）",
                    upstream.label
                ));
            }
            mark_upstream_available(upstream);
            response
        }
        Err(error) => {
            record_upstream_failure(upstream, is_upstream_timeout_error(&error));
            return Err(error);
        }
    };
    Ok(UpstreamForwardResponse {
        response,
        upstream: format_upstream(upstream),
        duration_ms: duration_ms(started.elapsed()),
    })
}

pub(crate) fn is_upstream_temporarily_unhealthy(upstream: &RuntimeUpstream, now: u64) -> bool {
    upstream.unhealthy_until.load(Ordering::Relaxed) > now
}

pub(crate) fn mark_upstream_available(upstream: &RuntimeUpstream) {
    upstream.consecutive_failures.store(0, Ordering::Release);
    upstream.unhealthy_until.store(0, Ordering::Release);
    reset_half_open_probe();
}

pub(crate) fn mark_upstream_unhealthy(upstream: &RuntimeUpstream) {
    upstream.unhealthy_until.store(
        current_second().saturating_add(UPSTREAM_FAILURE_BACKOFF_SECONDS),
        Ordering::Relaxed,
    );
}

fn record_upstream_failure(upstream: &RuntimeUpstream, is_timeout: bool) {
    let now = current_second();
    let already_unhealthy = is_upstream_temporarily_unhealthy(upstream, now);
    let failures = upstream
        .consecutive_failures
        .fetch_add(1, Ordering::AcqRel)
        .saturating_add(1);
    if already_unhealthy || failures >= UPSTREAM_FAILURE_THRESHOLD {
        invalidate_resolved_endpoint(upstream);
        mark_upstream_unhealthy(upstream);
    } else if !is_timeout {
        // 单次读超时常见于目标域名的权威服务器无响应，不应销毁 DoH 连接池；
        // 非超时的连接/TLS 故障则重置句柄以便下次建连，但暂不拉黑上游 30 秒。
        invalidate_resolved_endpoint(upstream);
    }
}

fn is_upstream_timeout_error(error: &str) -> bool {
    error.contains("超时")
        || error.contains("timed out")
        || error.contains("TimedOut")
        || error.contains("(os error 10060)")
}

fn format_upstream(upstream: &RuntimeUpstream) -> String {
    upstream.label.clone()
}

pub(super) fn format_upstream_server(server: &UpstreamServer) -> String {
    match server {
        UpstreamServer::Udp(addr) => addr.to_string(),
        UpstreamServer::UdpHostname { hostname, port } => format!("{hostname}:{port}"),
        UpstreamServer::Doh(url) => normalize_doh_upstream_label(url),
        UpstreamServer::Tls { hostname, port } => format!("tls://{hostname}:{port}"),
        UpstreamServer::Quic { hostname, port } => format!("quic://{hostname}:{port}"),
    }
}

fn normalize_doh_upstream_label(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let default_port = match scheme {
        "https" => "443",
        "http" => "80",
        _ => return url.to_string(),
    };
    let slash_index = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..slash_index];
    if authority.contains(':') {
        return url.to_string();
    }
    format!(
        "{scheme}://{authority}:{default_port}{}",
        &rest[slash_index..]
    )
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

fn forward_udp_addresses(
    query: &[u8],
    upstream_addrs: &[SocketAddr],
    socket_pools: &[Mutex<Vec<UdpSocket>>],
    next_address: &AtomicUsize,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    if upstream_addrs.is_empty() || upstream_addrs.len() != socket_pools.len() {
        return Err("上游 DNS 没有可用地址".into());
    }

    let start = next_address.fetch_add(1, Ordering::Relaxed) % upstream_addrs.len();
    let mut last_error = None;
    for offset in 0..upstream_addrs.len() {
        remaining_upstream_timeout(deadline)?;
        let index = (start + offset) % upstream_addrs.len();
        match forward_udp(query, upstream_addrs[index], &socket_pools[index], deadline) {
            Ok(response) => return Ok(response),
            Err(error) => last_error = Some(format!("{}：{error}", upstream_addrs[index])),
        }
    }

    Err(last_error.unwrap_or_else(|| "上游 DNS 没有可用地址".into()))
}

fn forward_udp(
    query: &[u8],
    upstream_addr: SocketAddr,
    socket_pool: &Mutex<Vec<UdpSocket>>,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let socket = checkout_udp_socket(socket_pool, upstream_addr)?;
    // 出错（含超时）的 socket 缓冲区里可能有迟到的旧响应，直接丢弃不归还
    let response = udp_exchange(&socket, query, deadline)?;
    return_udp_socket(socket_pool, socket);

    if response_is_truncated(&response) {
        return forward_tcp(query, upstream_addr, deadline);
    }
    Ok(response)
}

fn checkout_udp_socket(
    socket_pool: &Mutex<Vec<UdpSocket>>,
    upstream_addr: SocketAddr,
) -> Result<UdpSocket, String> {
    if let Ok(mut sockets) = socket_pool.lock()
        && let Some(socket) = sockets.pop()
    {
        return Ok(socket);
    }

    let bind_addr = if upstream_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket =
        UdpSocket::bind(bind_addr).map_err(|e| format!("创建上游 DNS UDP 连接失败：{e}"))?;
    socket
        .connect(upstream_addr)
        .map_err(|e| format!("连接上游 DNS 失败：{e}"))?;
    Ok(socket)
}

fn return_udp_socket(socket_pool: &Mutex<Vec<UdpSocket>>, socket: UdpSocket) {
    if let Ok(mut sockets) = socket_pool.lock()
        && sockets.len() < UDP_SOCKET_POOL_CAPACITY
    {
        sockets.push(socket);
    }
}

fn udp_exchange(
    socket: &UdpSocket,
    query: &[u8],
    query_deadline: Instant,
) -> Result<Vec<u8>, String> {
    socket
        .send(query)
        .map_err(|e| format!("请求上游 DNS 失败：{e}"))?;

    let deadline = (Instant::now() + UPSTREAM_TIMEOUT).min(query_deadline);
    let mut buffer = [0_u8; MAX_DNS_PACKET_SIZE];
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .ok_or_else(|| "读取上游 DNS 响应超时".to_string())?;
        socket
            .set_read_timeout(Some(remaining))
            .map_err(|e| format!("设置上游 DNS 超时失败：{e}"))?;

        let len = socket
            .recv(&mut buffer)
            .map_err(|e| format!("读取上游 DNS 响应失败：{e}"))?;
        // 复用的 socket 可能收到上一次超时查询的迟到响应，用 txid 过滤后继续等待
        if len >= 2 && buffer[0..2] == query[0..2] {
            return Ok(buffer[..len].to_vec());
        }
    }
}

fn forward_tcp(
    query: &[u8],
    upstream_addr: SocketAddr,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let query_len =
        u16::try_from(query.len()).map_err(|_| "DNS TCP 请求长度超过 65535 字节".to_string())?;
    let connect_timeout = remaining_upstream_timeout(deadline)?;
    let mut stream = TcpStream::connect_timeout(&upstream_addr, connect_timeout)
        .map_err(|e| format!("创建上游 DNS TCP 连接失败：{e}"))?;
    let write_timeout = remaining_upstream_timeout(deadline)?;
    stream
        .set_write_timeout(Some(write_timeout))
        .map_err(|e| format!("设置上游 DNS TCP 写入超时失败：{e}"))?;

    stream
        .write_all(&query_len.to_be_bytes())
        .and_then(|_| stream.write_all(query))
        .map_err(|e| format!("请求上游 DNS TCP 失败：{e}"))?;

    let mut len_buf = [0_u8; 2];
    let read_timeout = remaining_upstream_timeout(deadline)?;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("设置上游 DNS TCP 读取超时失败：{e}"))?;
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("读取上游 DNS TCP 响应长度失败：{e}"))?;
    let response_len = u16::from_be_bytes(len_buf) as usize;
    if response_len == 0 {
        return Err("上游 DNS TCP 返回空响应".to_string());
    }

    let mut response = vec![0_u8; response_len];
    let read_timeout = remaining_upstream_timeout(deadline)?;
    stream
        .set_read_timeout(Some(read_timeout))
        .map_err(|e| format!("设置上游 DNS TCP 读取超时失败：{e}"))?;
    stream
        .read_exact(&mut response)
        .map_err(|e| format!("读取上游 DNS TCP 响应失败：{e}"))?;
    Ok(response)
}

fn forward_doh(
    query: &[u8],
    url: &str,
    client: &reqwest::blocking::Client,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut request_body = query.to_vec();
    if request_body.len() >= 2 {
        request_body[0] = 0;
        request_body[1] = 0;
    }

    let mut response = client
        .post(url)
        .timeout(remaining_upstream_timeout(deadline)?)
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .body(request_body)
        .send()
        .map_err(|e| {
            if e.is_timeout() {
                format!("请求 DoH 上游超时：{e}")
            } else {
                format!("请求 DoH 上游失败：{e}")
            }
        })?
        .error_for_status()
        .map_err(|e| format!("DoH 上游返回错误：{e}"))?;

    if !response.status().is_success() {
        return Err(format!("DoH 上游返回非成功状态：{}", response.status()));
    }
    validate_doh_response_headers(response.headers())?;
    let mut response = read_limited_doh_body(&mut response)?;
    if response.len() >= 2 && query.len() >= 2 {
        response[0..2].copy_from_slice(&query[0..2]);
    }
    Ok(response)
}

fn remaining_upstream_timeout(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
        .map(|remaining| remaining.min(UPSTREAM_TIMEOUT))
        .ok_or_else(|| "上游 DNS 查询超过总超时".to_string())
}

fn validate_doh_response_headers(headers: &reqwest::header::HeaderMap) -> Result<(), String> {
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !content_type
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/dns-message"))
    {
        return Err(format!("DoH 上游返回了无效 Content-Type：{content_type}"));
    }

    if let Some(content_length) = headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        && content_length > MAX_DNS_PACKET_SIZE as u64
    {
        return Err("DoH 响应长度超过 65535 字节".into());
    }
    Ok(())
}

fn read_limited_doh_body(reader: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut response = Vec::new();
    reader
        .take((MAX_DNS_PACKET_SIZE + 1) as u64)
        .read_to_end(&mut response)
        .map_err(|e| format!("读取 DoH 响应失败：{e}"))?;
    if response.len() > MAX_DNS_PACKET_SIZE {
        return Err("DoH 响应长度超过 65535 字节".into());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn example_a_query() -> Vec<u8> {
        vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e',
            b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00,
            0x01,
        ]
    }

    fn spawn_udp_upstream(
        response_delay: Duration,
        valid_response: bool,
    ) -> (
        RuntimeUpstream,
        mpsc::Receiver<Instant>,
        thread::JoinHandle<()>,
    ) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("测试 UDP 上游应可绑定");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("应可设置测试 UDP 上游超时");
        let address = socket.local_addr().unwrap();
        let upstream = RuntimeUpstream::new(UpstreamServer::Udp(address), &[]);
        let (received_sender, received_receiver) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut buffer = [0_u8; MAX_DNS_PACKET_SIZE];
            let (len, client) = socket
                .recv_from(&mut buffer)
                .expect("测试 UDP 上游应收到查询");
            let _ = received_sender.send(Instant::now());
            thread::sleep(response_delay);
            if valid_response {
                buffer[2] |= 0x80;
            }
            socket
                .send_to(&buffer[..len], client)
                .expect("测试 UDP 上游应可返回响应");
        });
        (upstream, received_receiver, handle)
    }

    fn spawn_blocked_udp_upstream() -> (
        RuntimeUpstream,
        mpsc::Receiver<Instant>,
        mpsc::Sender<()>,
        thread::JoinHandle<()>,
    ) {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("测试 UDP 上游应可绑定");
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("应可设置测试 UDP 上游超时");
        let address = socket.local_addr().unwrap();
        let upstream = RuntimeUpstream::new(UpstreamServer::Udp(address), &[]);
        let (received_sender, received_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut buffer = [0_u8; MAX_DNS_PACKET_SIZE];
            let (len, client) = socket
                .recv_from(&mut buffer)
                .expect("测试 UDP 上游应收到查询");
            let _ = received_sender.send(Instant::now());
            release_receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("测试应释放被阻塞的主上游");
            buffer[2] |= 0x80;
            socket
                .send_to(&buffer[..len], client)
                .expect("测试 UDP 上游应可返回响应");
        });
        (upstream, received_receiver, release_sender, handle)
    }

    #[test]
    fn encrypted_addresses_share_the_remaining_connection_deadline() {
        let remaining = Duration::from_secs(9);

        assert_eq!(
            encrypted_address_attempt_timeout(remaining, 3),
            Duration::from_secs(3)
        );
        assert_eq!(encrypted_address_attempt_timeout(remaining, 1), remaining);
    }

    #[test]
    fn unavailable_hostname_upstream_does_not_abort_runtime_build() {
        let upstreams = build_runtime_upstreams(
            vec![
                UpstreamServer::Doh("https://".into()),
                UpstreamServer::Udp("127.0.0.1:53".parse().unwrap()),
            ],
            &[],
        );

        assert_eq!(upstreams.len(), 2);
        assert!(upstreams[0].doh_client.lock().unwrap().is_none());
        assert!(upstreams[1].udp_state.lock().unwrap().is_some());
    }

    #[test]
    fn hostname_udp_upstream_uses_system_fallback_only_during_startup() {
        let upstream = RuntimeUpstream::new(
            UpstreamServer::UdpHostname {
                hostname: "localhost".into(),
                port: 53,
            },
            &[],
        );
        assert!(upstream.udp_state.lock().unwrap().is_some());

        invalidate_resolved_endpoint(&upstream);
        assert!(upstream.udp_state.lock().unwrap().is_none());
        assert!(upstream.resolution_retry_at.load(Ordering::Relaxed) > current_second());

        upstream.resolution_retry_at.store(0, Ordering::Relaxed);
        let error = match current_udp_state(&upstream, Instant::now() + Duration::from_secs(1)) {
            Ok(_) => panic!("runtime resolution must not recurse through the system DNS resolver"),
            Err(error) => error,
        };
        assert!(error.contains("bootstrap DNS"));
    }

    #[test]
    fn runtime_udp_and_doh_resolution_respect_query_deadline() {
        let blackhole = UdpSocket::bind("127.0.0.1:0").expect("blackhole bootstrap should bind");
        let bootstrap = blackhole.local_addr().unwrap();

        let mut udp =
            RuntimeUpstream::new(UpstreamServer::Udp("127.0.0.1:53".parse().unwrap()), &[]);
        udp.server = UpstreamServer::UdpHostname {
            hostname: "dns.example.test".into(),
            port: 53,
        };
        udp.bootstrap_servers = Arc::new(vec![bootstrap]);
        *udp.udp_state.lock().unwrap() = None;

        let started = Instant::now();
        assert!(
            current_udp_state(&udp, started + Duration::from_millis(150)).is_err(),
            "UDP hostname resolution should time out"
        );
        assert!(started.elapsed() < Duration::from_secs(1));

        let mut doh = RuntimeUpstream::new(
            UpstreamServer::Doh("https://127.0.0.1/dns-query".into()),
            &[],
        );
        doh.server = UpstreamServer::Doh("https://dns.example.test/dns-query".into());
        doh.bootstrap_servers = Arc::new(vec![bootstrap]);
        *doh.doh_client.lock().unwrap() = None;

        let started = Instant::now();
        assert!(
            current_doh_client(
                &doh,
                "https://dns.example.test/dns-query",
                started + Duration::from_millis(150),
            )
            .is_err(),
            "DoH hostname resolution should time out"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn resolved_endpoint_lock_wait_respects_query_deadline() {
        let upstream = RuntimeUpstream::new(
            UpstreamServer::UdpHostname {
                hostname: "localhost".into(),
                port: 53,
            },
            &[],
        );
        let state = Arc::clone(&upstream.udp_state);
        let (locked_sender, locked_receiver) = mpsc::channel();
        let holder = thread::spawn(move || {
            let _guard = state.lock().unwrap();
            locked_sender.send(()).unwrap();
            thread::sleep(Duration::from_millis(250));
        });
        locked_receiver.recv().unwrap();

        let started = Instant::now();
        let error = match current_udp_state(&upstream, started + Duration::from_millis(50)) {
            Ok(_) => panic!("等待解析状态锁也应受查询截止时间限制"),
            Err(error) => error,
        };
        assert!(error.contains("超过总超时"));
        assert!(started.elapsed() < Duration::from_millis(200));
        holder.join().unwrap();
    }

    #[test]
    fn fastest_address_probe_rejects_non_public_targets() {
        assert!(!is_probe_allowed("127.0.0.1".parse().unwrap()));
        assert!(!is_probe_allowed("192.168.1.1".parse().unwrap()));
        assert!(!is_probe_allowed("169.254.169.254".parse().unwrap()));
        assert!(!is_probe_allowed("::1".parse().unwrap()));
        assert!(!is_probe_allowed("fc00::1".parse().unwrap()));
        assert!(is_probe_allowed("8.8.8.8".parse().unwrap()));
        assert!(is_probe_allowed("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn doh_rejects_redirect_response_without_contacting_location() {
        use std::{
            io::{Read, Write},
            net::TcpListener,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/dns-query", listener.local_addr().unwrap());
        let location = target.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 4096];
            assert!(stream.read(&mut request).unwrap() > 0);
            write!(stream,"HTTP/1.1 307 Temporary Redirect\r\nLocation: http://{location}/other\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let client = build_doh_client(&url, &[]).unwrap();
        let error = forward_doh(
            &[0; 12],
            &url,
            &client,
            Instant::now() + Duration::from_secs(3),
        )
        .unwrap_err();
        assert!(error.contains("307"), "{error}");
        target.set_nonblocking(true).unwrap();
        assert_eq!(
            target.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        server.join().unwrap();
    }

    #[test]
    fn doh_body_reader_enforces_dns_message_limit() {
        let mut valid = Cursor::new(vec![0_u8; MAX_DNS_PACKET_SIZE]);
        assert_eq!(
            read_limited_doh_body(&mut valid).unwrap().len(),
            MAX_DNS_PACKET_SIZE
        );

        let mut oversized = Cursor::new(vec![0_u8; MAX_DNS_PACKET_SIZE + 1]);
        assert!(read_limited_doh_body(&mut oversized).is_err());
    }

    #[test]
    fn doh_headers_require_dns_message_content_type() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(CONTENT_TYPE, "application/dns-message".parse().unwrap());
        assert!(validate_doh_response_headers(&headers).is_ok());

        headers.insert(CONTENT_TYPE, "text/html".parse().unwrap());
        assert!(validate_doh_response_headers(&headers).is_err());

        headers.insert(CONTENT_TYPE, "application/dns-message".parse().unwrap());
        headers.insert(
            CONTENT_LENGTH,
            (MAX_DNS_PACKET_SIZE + 1).to_string().parse().unwrap(),
        );
        assert!(validate_doh_response_headers(&headers).is_err());
    }

    #[test]
    fn hickory_transport_restores_client_query_id() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("测试 UDP 上游应可绑定");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("应可设置测试 UDP 上游超时");
        let address = socket.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut buffer = [0_u8; MAX_DNS_PACKET_SIZE];
            let (len, client) = socket.recv_from(&mut buffer).expect("应收到 Hickory 查询");
            buffer[2] |= 0x80;
            socket
                .send_to(&buffer[..len], client)
                .expect("应返回 Hickory 响应");
        });
        let upstream = RuntimeUpstream::new(UpstreamServer::Udp(address), &[]);
        let query = example_a_query();

        let response = forward_hickory(&query, &upstream, Instant::now() + Duration::from_secs(2))
            .expect("Hickory UDP 转发应成功");

        assert_eq!(&response[..2], &query[..2]);
        assert_ne!(response[2] & 0x80, 0);
        server.join().unwrap();
    }

    #[test]
    fn dnssec_mode_sets_do_and_ad_bits() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("测试 UDP 上游应可绑定");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("应可设置测试 UDP 上游超时");
        let address = socket.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut buffer = [0_u8; MAX_DNS_PACKET_SIZE];
            let (len, client) = socket.recv_from(&mut buffer).expect("应收到 DNSSEC 查询");
            let request = Message::from_vec(&buffer[..len]).expect("DNSSEC 查询应可解析");
            assert!(request.metadata.authentic_data, "请求应设置 AD 位");
            assert!(
                request
                    .edns
                    .as_ref()
                    .is_some_and(|edns| edns.flags().dnssec_ok),
                "请求应设置 EDNS DO 位"
            );
            buffer[2] |= 0x80;
            buffer[3] |= 0x20;
            socket
                .send_to(&buffer[..len], client)
                .expect("应返回 DNSSEC 响应");
        });
        let upstream = RuntimeUpstream::new_with_dnssec(UpstreamServer::Udp(address), &[], true);
        let query = example_a_query();

        let response = forward_hickory(&query, &upstream, Instant::now() + Duration::from_secs(2))
            .expect("DNSSEC 模式转发应成功");

        assert_ne!(response[3] & 0x20, 0, "应保留上游 DNSSEC AD 标记");
        server.join().unwrap();
    }

    #[test]
    #[ignore = "需要访问公共 DoT 服务"]
    fn live_dot_query() {
        let upstream = RuntimeUpstream::new_with_dnssec(
            UpstreamServer::Tls {
                hostname: "dns.alidns.com".into(),
                port: 853,
            },
            &["223.5.5.5:53".parse().unwrap()],
            false,
        );
        let response = forward_to_upstream(
            &example_a_query(),
            &upstream,
            Instant::now() + Duration::from_secs(8),
            &Arc::new(UpstreamTraffic::default()),
        )
        .expect("公共 DoT 查询应成功");
        assert_eq!(&response.response[..2], &[0x12, 0x34]);
    }

    #[test]
    #[ignore = "需要访问公共 DoQ 服务"]
    fn live_doq_query() {
        let upstream = RuntimeUpstream::new_with_dnssec(
            UpstreamServer::Quic {
                hostname: "dns.adguard-dns.com".into(),
                port: 853,
            },
            &["94.140.14.14:53".parse().unwrap()],
            false,
        );
        let response = forward_to_upstream(
            &example_a_query(),
            &upstream,
            Instant::now() + Duration::from_secs(8),
            &Arc::new(UpstreamTraffic::default()),
        )
        .expect("公共 DoQ 查询应成功");
        assert_eq!(&response.response[..2], &[0x12, 0x34]);
    }

    #[test]
    fn dnssec_mode_sets_do_bit_and_rejects_servfail() {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("测试 UDP 上游应可绑定");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("应可设置测试 UDP 上游超时");
        let address = socket.local_addr().unwrap();
        let (query_sender, query_receiver) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut buffer = [0_u8; MAX_DNS_PACKET_SIZE];
            let (len, client) = socket.recv_from(&mut buffer).expect("应收到 DNSSEC 查询");
            query_sender.send(buffer[..len].to_vec()).unwrap();
            buffer[2] |= 0x80;
            buffer[3] = (buffer[3] & 0xf0) | 0x02;
            socket
                .send_to(&buffer[..len], client)
                .expect("应返回 SERVFAIL 响应");
        });
        let upstream = RuntimeUpstream::new_with_dnssec(UpstreamServer::Udp(address), &[], true);

        let error = match forward_to_upstream(
            &example_a_query(),
            &upstream,
            Instant::now() + Duration::from_secs(2),
            &Arc::new(UpstreamTraffic::default()),
        ) {
            Ok(_) => panic!("DNSSEC 模式必须拒绝 SERVFAIL"),
            Err(error) => error,
        };
        let sent = Message::from_vec(&query_receiver.recv().unwrap()).unwrap();

        assert!(
            sent.edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok)
        );
        assert!(error.contains("DNSSEC 验证失败"));
        server.join().unwrap();
    }

    #[test]
    fn parallel_request_control_rejects_cancelled_and_expired_tasks() {
        let active = ParallelRequestControl::new(Instant::now() + Duration::from_secs(1));
        assert!(active.can_start());
        active.cancel();
        assert!(!active.can_start());

        let expired = ParallelRequestControl::new(Instant::now());
        assert!(!expired.can_start());
    }

    #[test]
    fn recv_until_returns_buffered_value_after_deadline() {
        let (sender, receiver) = mpsc::channel();
        sender.send(42).unwrap();

        assert_eq!(recv_until(&receiver, Instant::now()), Some(42));
    }

    #[test]
    fn parallel_upstream_selection_rotates_and_skips_unhealthy_servers() {
        let upstreams = [5301, 5302, 5303].map(|port| {
            RuntimeUpstream::new(UpstreamServer::Udp(([127, 0, 0, 1], port).into()), &[])
        });
        upstreams[1]
            .unhealthy_until
            .store(u64::MAX, Ordering::Relaxed);

        let selected = select_parallel_upstreams(&upstreams, 1)
            .into_iter()
            .map(|upstream| upstream.label)
            .collect::<Vec<_>>();

        assert_eq!(
            selected,
            vec![upstreams[2].label.clone(), upstreams[0].label.clone()]
        );
    }

    #[test]
    fn all_unhealthy_load_balanced_upstreams_fail_without_retrying() {
        let _guard = lock_half_open_probe();
        let upstreams = [5301, 5302, 5303].map(|port| {
            RuntimeUpstream::new(UpstreamServer::Udp(([127, 0, 0, 1], port).into()), &[])
        });
        for upstream in &upstreams {
            upstream.unhealthy_until.store(u64::MAX, Ordering::Relaxed);
        }
        // 占掉全局探测名额，确保这一轮不会有查询被放行去等超时
        HALF_OPEN_PROBE_AFTER.store(u64::MAX, Ordering::Relaxed);

        let error = match forward_load_balanced(
            &example_a_query(),
            &upstreams,
            &AtomicUsize::new(0),
            Instant::now() + Duration::from_secs(1),
            &Arc::new(UpstreamTraffic::default()),
        ) {
            Ok(_) => panic!("全体退避时应快速失败"),
            Err(error) => error,
        };

        assert_eq!(error, "所有上游 DNS 暂不可用");
    }

    #[test]
    fn load_balanced_query_tries_remaining_healthy_upstreams() {
        let _guard = lock_half_open_probe();
        let (first, first_received, first_handle) = spawn_udp_upstream(Duration::ZERO, false);
        let (second, second_received, second_handle) = spawn_udp_upstream(Duration::ZERO, false);
        let (third, third_received, third_handle) = spawn_udp_upstream(Duration::ZERO, true);
        let third_label = third.label.clone();

        let upstreams = vec![first, second, third];
        let response = forward_load_balanced(
            &example_a_query(),
            &upstreams,
            &AtomicUsize::new(0),
            Instant::now() + Duration::from_secs(5),
            &Arc::new(UpstreamTraffic::default()),
        )
        .unwrap();
        assert_eq!(response.upstream, third_label);
        first_received
            .recv_timeout(Duration::from_secs(1))
            .expect("第一个上游应收到请求");
        second_received
            .recv_timeout(Duration::from_secs(1))
            .expect("第二个上游应作为故障切换收到请求");
        third_received
            .recv_timeout(Duration::from_secs(1))
            .expect("前两个上游失败后应继续尝试第三个上游");

        first_handle.join().unwrap();
        second_handle.join().unwrap();
        third_handle.join().unwrap();
    }

    fn lock_half_open_probe() -> std::sync::MutexGuard<'static, ()> {
        let guard = HALF_OPEN_PROBE_TEST_GUARD
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        HALF_OPEN_PROBE_AFTER.store(0, Ordering::Relaxed);
        HALF_OPEN_PROBE_CURSOR.store(0, Ordering::Relaxed);
        guard
    }

    #[test]
    fn unhealthy_upstream_allows_bounded_half_open_probe() {
        let _guard = lock_half_open_probe();
        let upstream =
            RuntimeUpstream::new(UpstreamServer::Udp("127.0.0.1:5301".parse().unwrap()), &[]);
        upstream.unhealthy_until.store(u64::MAX, Ordering::Relaxed);

        assert_eq!(
            select_parallel_upstreams(std::slice::from_ref(&upstream), 0).len(),
            1
        );
        assert!(select_parallel_upstreams(std::slice::from_ref(&upstream), 0).is_empty());

        mark_upstream_available(&upstream);
        assert_eq!(select_parallel_upstreams(&[upstream], 0).len(), 1);
    }

    /// 模拟上游完全不可达的时段，量化用户查询的实际等待。默认跳过：
    ///   cargo test --release --lib measures_outage -- --ignored --nocapture
    /// 对照组用每上游独立计时（修复前的行为）复现旧的探测放行方式。
    #[test]
    #[ignore]
    fn measures_outage_query_latency() {
        let _guard = lock_half_open_probe();
        // 绑住端口但从不回复，等价于上游“收得到、不响应”的真实中断
        // （指向未监听端口会立刻收到 ICMP 端口不可达，测不出等待）
        let blackholes: Vec<UdpSocket> = (0..4)
            .map(|_| UdpSocket::bind("127.0.0.1:0").expect("blackhole should bind"))
            .collect();
        let upstreams: Vec<_> = blackholes
            .iter()
            .map(|socket| {
                RuntimeUpstream::new(
                    UpstreamServer::Udp(socket.local_addr().expect("addr should read")),
                    &[],
                )
            })
            .collect();

        // 按实测的查询速率（约 1.7 次/秒）铺满 10 秒
        const QUERIES: usize = 17;
        const GAP: Duration = Duration::from_millis(600);
        let run = |legacy: bool| {
            for upstream in &upstreams {
                mark_upstream_unhealthy(upstream);
            }
            HALF_OPEN_PROBE_AFTER.store(0, Ordering::Relaxed);
            let next = AtomicUsize::new(0);
            let mut waits = Vec::new();
            for _ in 0..QUERIES {
                if legacy {
                    // 复现修复前的效果：每个上游各有一个探测名额，
                    // 该查询速率下每次查询都能拿到，于是每次都等满超时。
                    HALF_OPEN_PROBE_AFTER.store(0, Ordering::Relaxed);
                }
                let started = Instant::now();
                let _ = forward_parallel(
                    &example_a_query(),
                    &upstreams,
                    &next,
                    Instant::now() + Duration::from_secs(2),
                    None,
                    &Arc::new(UpstreamTraffic::default()),
                );
                waits.push(started.elapsed().as_millis());
                std::thread::sleep(GAP);
            }
            waits
        };

        let legacy = run(true);
        let fixed = run(false);
        let summarize = |label: &str, waits: &[u128]| {
            let slow = waits.iter().filter(|w| **w >= 100).count();
            let total: u128 = waits.iter().sum();
            println!("  {label}");
            println!(
                "     等满超时 {slow} 次 / 立即失败 {} 次   平均 {:.0} ms",
                waits.len() - slow,
                total as f64 / waits.len() as f64
            );
            println!("     逐次(ms) {waits:?}");
        };
        println!("\n===== 上游完全不可达时的查询等待（{QUERIES} 次 / 10 秒窗口，4 个上游）=====");
        summarize("修复前（每上游各一个探测名额）：", &legacy);
        summarize("修复后（全局共享名额，5 秒一次）：", &fixed);
        let legacy_slow = legacy.iter().filter(|wait| **wait >= 100).count();
        let fixed_slow = fixed.iter().filter(|wait| **wait >= 100).count();
        let legacy_total: u128 = legacy.iter().sum();
        let fixed_total: u128 = fixed.iter().sum();
        assert!(fixed_slow < legacy_slow / 2, "受控探测应显著减少超时查询");
        assert!(
            fixed_total < legacy_total / 2,
            "故障窗口总等待应至少降低一半"
        );
    }

    /// 探测名额必须是全局的：多个上游同时退避时，一轮里也只放行一个探测。
    /// 否则每个上游各放行一个，故障期间的查询会挨个等满超时。
    #[test]
    fn half_open_probe_budget_is_shared_across_upstreams() {
        let _guard = lock_half_open_probe();
        let upstreams = [5311, 5312, 5313, 5314].map(|port| {
            RuntimeUpstream::new(UpstreamServer::Udp(([127, 0, 0, 1], port).into()), &[])
        });
        for upstream in &upstreams {
            upstream.unhealthy_until.store(u64::MAX, Ordering::Relaxed);
        }

        assert_eq!(
            select_parallel_upstreams(&upstreams, 0).len(),
            1,
            "第一次应放行一个探测"
        );
        for _ in 0..upstreams.len() * 3 {
            assert!(
                select_parallel_upstreams(&upstreams, 0).is_empty(),
                "同一节流窗口内不应再放行任何探测"
            );
        }
    }

    /// 连续的探测应轮流落到不同上游，避免死盯一个已经彻底不可用的上游。
    #[test]
    fn half_open_probe_rotates_across_upstreams() {
        let _guard = lock_half_open_probe();
        // 偶数个上游可复现旧实现中 (start + cursor) 步长为 2、只覆盖一半的问题。
        let upstreams = [5321, 5322, 5323, 5324].map(|port| {
            RuntimeUpstream::new(UpstreamServer::Udp(([127, 0, 0, 1], port).into()), &[])
        });
        for upstream in &upstreams {
            upstream.unhealthy_until.store(u64::MAX, Ordering::Relaxed);
        }

        let mut probed = Vec::new();
        for start in 0..upstreams.len() {
            HALF_OPEN_PROBE_AFTER.store(0, Ordering::Relaxed);
            // 真实调用里的 start 同样会随查询前进；轮转不能依赖它保持不变。
            let selected = select_parallel_upstreams(&upstreams, start);
            assert_eq!(selected.len(), 1);
            probed.push(selected[0].label.clone());
        }
        probed.sort();
        probed.dedup();
        assert_eq!(
            probed.len(),
            upstreams.len(),
            "连续探测应覆盖到每个上游，实际只覆盖了 {probed:?}"
        );
    }

    #[test]
    fn load_balanced_query_respects_shared_deadline() {
        let sockets = (0..3)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect::<Vec<_>>();
        let upstreams = sockets
            .iter()
            .map(|socket| {
                RuntimeUpstream::new(UpstreamServer::Udp(socket.local_addr().unwrap()), &[])
            })
            .collect::<Vec<_>>();
        let started = Instant::now();

        assert!(
            forward_load_balanced(
                &example_a_query(),
                &upstreams,
                &AtomicUsize::new(0),
                started + Duration::from_millis(200),
                &Arc::new(UpstreamTraffic::default()),
            )
            .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn parallel_requests_fan_out_before_primary_response() {
        let _guard = lock_half_open_probe();
        // 完整测试套件会共享弹性 I/O 线程池。低核数 runner 上任务可能排队超过
        // 固定的模拟延迟，所以由测试显式阻塞第一个上游，避免把调度快慢误判为逻辑失败。
        let (slow, slow_received, slow_release, slow_handle) = spawn_blocked_udp_upstream();
        let (fast, fast_received, fast_handle) = spawn_udp_upstream(Duration::ZERO, true);
        let fast_label = fast.label.clone();
        let upstreams = vec![slow, fast];

        let response = forward_parallel(
            &example_a_query(),
            &upstreams,
            &AtomicUsize::new(0),
            Instant::now() + Duration::from_secs(3),
            None,
            &Arc::new(UpstreamTraffic::default()),
        );
        let primary_received_at = slow_received.recv_timeout(Duration::from_secs(1));
        let parallel_received_at = fast_received.recv_timeout(Duration::from_secs(1));
        let _ = slow_release.send(());

        slow_handle.join().unwrap();
        fast_handle.join().unwrap();

        let response = response.expect("并行上游应成功响应");
        primary_received_at.expect("第一个上游应收到请求");
        parallel_received_at.expect("第二个上游应在第一个上游响应前收到同批请求");

        assert_eq!(response.upstream, fast_label);
    }

    #[test]
    fn single_timeout_does_not_open_circuit_or_drop_doh_client() {
        let upstream = RuntimeUpstream::new(
            UpstreamServer::Doh("https://127.0.0.1/dns-query".into()),
            &[],
        );
        assert!(upstream.doh_client.lock().unwrap().is_some());

        record_upstream_failure(&upstream, true);
        assert!(
            !is_upstream_temporarily_unhealthy(&upstream, current_second()),
            "单次超时不应直接熔断上游"
        );
        assert!(
            upstream.doh_client.lock().unwrap().is_some(),
            "单次超时不应销毁 DoH 客户端连接池"
        );

        record_upstream_failure(&upstream, true);
        assert!(
            !is_upstream_temporarily_unhealthy(&upstream, current_second()),
            "未达连续失败阈值前不应熔断"
        );

        record_upstream_failure(&upstream, true);
        assert!(
            is_upstream_temporarily_unhealthy(&upstream, current_second()),
            "连续失败达到阈值后应触发熔断退避"
        );
        assert!(
            upstream.doh_client.lock().unwrap().is_none(),
            "触发熔断后应重置失效的 DoH 客户端"
        );

        mark_upstream_available(&upstream);
        assert_eq!(upstream.consecutive_failures.load(Ordering::Acquire), 0);
        assert!(!is_upstream_temporarily_unhealthy(
            &upstream,
            current_second()
        ));
    }
}
