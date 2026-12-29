#![cfg_attr(
    all(
        feature = "desktop",
        not(feature = "system-service"),
        any(target_os = "linux", target_os = "macos")
    ),
    allow(dead_code)
)]

use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use reqwest::{
    Url,
    header::{CONTENT_LENGTH, CONTENT_TYPE, LOCATION},
};
use serde::Serialize;

use crate::{
    config::{self, AppConfig, FilterProxyMode, FilterSubscription},
    dns,
};

const MAX_REDIRECTS: usize = 5;
const BYTES_PER_MIB: u64 = 1024 * 1024;
const FILTER_DOWNLOAD_CONCURRENCY: usize = 3;
const FILTER_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const FILTER_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
/// 至少有一个清单真正到期时，将未来 30 分钟内即将到期的清单合并进同一轮更新，
/// 避免多个清单错峰到期导致每周期反复触发数次全量规则重编译与写盘。
const FILTER_DUE_COALESCE_WINDOW_SECONDS: u64 = 30 * 60;

#[derive(Debug, Clone, Serialize)]
pub struct FilterUpdateReport {
    pub updated: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct FilterUpdateProgress {
    pub total: usize,
    pub completed: usize,
    pub updated: usize,
    pub failed: usize,
}

#[derive(Debug, Clone)]
struct FilterDownloadJob {
    config_index: usize,
    id: String,
    name: String,
    url: String,
}

struct FilterDownloadOutcome {
    config_index: usize,
    summary: Result<dns::RuleSummary, String>,
}

pub fn update_enabled_filters<P>(
    data_dir: &Path,
    config: &mut AppConfig,
    cancelled: &AtomicBool,
    on_progress: P,
) -> Result<FilterUpdateReport, String>
where
    P: FnMut(FilterUpdateProgress),
{
    update_matching_filters(
        data_dir,
        config,
        "没有启用的远程清单",
        |_| true,
        cancelled,
        on_progress,
    )
}

pub fn update_due_filters<P>(
    data_dir: &Path,
    config: &mut AppConfig,
    now: u64,
    cancelled: &AtomicBool,
    on_progress: P,
) -> Result<FilterUpdateReport, String>
where
    P: FnMut(FilterUpdateProgress),
{
    let interval_seconds = u64::from(config.filter_update_interval_hours) * 3600;
    let has_any_due = has_due_filters(config, now);
    let effective_now = if has_any_due {
        let coalesce = FILTER_DUE_COALESCE_WINDOW_SECONDS.min(interval_seconds / 4);
        now.saturating_add(coalesce)
    } else {
        now
    };
    update_matching_filters(
        data_dir,
        config,
        "没有到期的远程清单",
        |filter| has_any_due && is_filter_due(filter, effective_now, interval_seconds),
        cancelled,
        on_progress,
    )
}

/// 只更新指定 id 的远程清单，供列表里的单条更新使用。
pub fn update_selected_filters<P>(
    data_dir: &Path,
    config: &mut AppConfig,
    ids: &[String],
    cancelled: &AtomicBool,
    on_progress: P,
) -> Result<FilterUpdateReport, String>
where
    P: FnMut(FilterUpdateProgress),
{
    update_matching_filters(
        data_dir,
        config,
        "没有需要更新的远程清单",
        |filter| ids.iter().any(|id| id == &filter.id),
        cancelled,
        on_progress,
    )
}

pub fn has_due_filters(config: &AppConfig, now: u64) -> bool {
    let interval_seconds = u64::from(config.filter_update_interval_hours) * 3600;
    config
        .filters
        .iter()
        .any(|filter| filter.enabled && is_filter_due(filter, now, interval_seconds))
}

fn is_filter_due(filter: &FilterSubscription, now: u64, interval_seconds: u64) -> bool {
    filter
        .last_updated
        .is_none_or(|updated| now.saturating_sub(updated) >= interval_seconds)
}

/// 未启用的清单永远不下载，其余由 should_update 决定；单条更新靠它只挑中选定的那条。
fn collect_download_jobs<F>(config: &AppConfig, should_update: F) -> Vec<FilterDownloadJob>
where
    F: Fn(&FilterSubscription) -> bool,
{
    config
        .filters
        .iter()
        .enumerate()
        .filter(|(_, filter)| filter.enabled && should_update(filter))
        .map(|(config_index, filter)| FilterDownloadJob {
            config_index,
            id: filter.id.clone(),
            name: filter.name.clone(),
            url: filter.url.clone(),
        })
        .collect()
}

fn update_matching_filters<F, P>(
    data_dir: &Path,
    config: &mut AppConfig,
    empty_message: &str,
    should_update: F,
    cancelled: &AtomicBool,
    mut on_progress: P,
) -> Result<FilterUpdateReport, String>
where
    F: Fn(&FilterSubscription) -> bool,
    P: FnMut(FilterUpdateProgress),
{
    let downloader = FilterDownloader::new(config, reqwest::Client::builder())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("创建清单下载运行时失败：{e}"))?;
    let jobs = collect_download_jobs(config, should_update);
    let total = jobs.len();
    let mut updated = 0;
    let mut failed = 0;
    let mut completed = 0;
    let max_size_mb = config.filter_max_size_mb;
    on_progress(FilterUpdateProgress {
        total,
        completed,
        updated,
        failed,
    });

    if total > 0 {
        let worker_count = total.min(FILTER_DOWNLOAD_CONCURRENCY);
        let next_job = AtomicUsize::new(0);
        let (outcome_tx, outcome_rx) = mpsc::sync_channel(worker_count);
        thread::scope(|scope| {
            for _ in 0..worker_count {
                let outcome_tx = outcome_tx.clone();
                let jobs = &jobs;
                let downloader = &downloader;
                let runtime = &runtime;
                let next_job = &next_job;
                scope.spawn(move || {
                    loop {
                        if cancelled.load(Ordering::Acquire) {
                            break;
                        }
                        let job_index = next_job.fetch_add(1, Ordering::AcqRel);
                        let Some(job) = jobs.get(job_index) else {
                            break;
                        };
                        let Some(outcome) = process_filter_download(
                            data_dir,
                            runtime,
                            downloader,
                            job,
                            max_size_mb,
                            cancelled,
                        ) else {
                            break;
                        };
                        if outcome_tx.send(outcome).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(outcome_tx);

            for outcome in outcome_rx {
                let filter = &mut config.filters[outcome.config_index];
                match outcome.summary {
                    Ok(summary) => {
                        filter.rule_count = summary.block_rules + summary.allow_rules;
                        filter.block_rule_count = summary.block_rules;
                        filter.allow_rule_count = summary.allow_rules;
                        filter.ignored_rule_count = summary.ignored_rules;
                        filter.ignored_comment_count = summary.ignored_comment_rules;
                        filter.ignored_regex_count = summary.ignored_regex_rules;
                        filter.ignored_unsupported_count = summary.ignored_unsupported_rules;
                        filter.ignored_invalid_count = summary.ignored_invalid_rules;
                        filter.last_updated = unix_now();
                        filter.last_error = None;
                        updated += 1;
                    }
                    Err(error) => {
                        filter.last_error = Some(error);
                        failed += 1;
                    }
                }
                completed += 1;
                on_progress(FilterUpdateProgress {
                    total,
                    completed,
                    updated,
                    failed,
                });
            }
        });
    }

    let cancelled_count = total.saturating_sub(completed);
    let message = if total == 0 {
        empty_message.to_string()
    } else if cancelled_count > 0 {
        format!("更新已取消：{updated} 个成功，{failed} 个失败，{cancelled_count} 个未处理")
    } else if failed == 0 {
        format!("已更新 {updated} 个远程清单")
    } else {
        format!("更新完成：{updated} 个成功，{failed} 个失败，请查看各清单状态")
    };

    Ok(FilterUpdateReport {
        updated,
        failed,
        cancelled: cancelled_count,
        message,
    })
}

struct PublicFilterResolver;

impl reqwest::dns::Resolve for PublicFilterResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name.as_str(), 0))
                .await?
                .collect::<Vec<_>>();
            checked_addresses(addresses)
        })
    }
}

fn checked_addresses(
    addresses: Vec<SocketAddr>,
) -> Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> {
    if addresses.is_empty()
        || addresses
            .iter()
            .any(|address| !public_filter_ip(address.ip()))
    {
        return Err("清单直连目标必须全部为公网 IP".into());
    }
    // 将已验证的同一组地址直接交给连接器，避免检查后再次解析。
    Ok(Box::new(addresses.into_iter()))
}

fn public_filter_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && a != 0
                && a < 224
                && !(a == 100 && (64..128).contains(&b))
                && !(a == 198 && matches!(b, 18 | 19))
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_unique_local()
                && !ip.is_unicast_link_local()
                && (ip.segments()[0] & 0xffc0) != 0xfec0
        }
    }
}

struct FilterDownloader {
    client: reqwest::Client,
    direct: bool,
    fallback_direct: Option<reqwest::Client>,
    system_proxy_unreachable: AtomicBool,
    allow_http: bool,
}

enum DownloadError {
    ProxyConnect {
        message: String,
        endpoint_dead: bool,
    },
    Other(String),
}

impl DownloadError {
    fn into_message(self) -> String {
        match self {
            Self::ProxyConnect { message, .. } | Self::Other(message) => message,
        }
    }
}

fn build_filter_http_client(
    builder: reqwest::ClientBuilder,
    proxy: Option<&str>,
) -> Result<reqwest::Client, String> {
    let mut builder = builder
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(FILTER_CONNECT_TIMEOUT)
        .user_agent(concat!("DnsBlackhole/", env!("CARGO_PKG_VERSION")));
    if let Some(proxy_url) = proxy {
        builder = builder.proxy(
            reqwest::Proxy::all(proxy_url).map_err(|e| format!("创建过滤器下载代理失败：{e}"))?,
        );
    } else {
        builder = builder.dns_resolver(std::sync::Arc::new(PublicFilterResolver));
    }
    builder
        .build()
        .map_err(|e| format!("创建下载客户端失败：{e}"))
}

fn is_system_proxy_connect_error(error: &reqwest::Error) -> bool {
    error.status().is_none() && (error.is_connect() || error.is_timeout())
}

fn is_proxy_endpoint_dead(error: &reqwest::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(current) = source {
        if let Some(io_err) = current.downcast_ref::<std::io::Error>()
            && matches!(
                io_err.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::AddrNotAvailable
                    | std::io::ErrorKind::NetworkUnreachable
                    | std::io::ErrorKind::HostUnreachable
            )
        {
            return true;
        }
        source = current.source();
    }
    error.is_connect() && error.is_timeout()
}

impl FilterDownloader {
    fn new(config: &AppConfig, builder: reqwest::ClientBuilder) -> Result<Self, String> {
        Self::new_with_fallback_builder(config, builder, reqwest::Client::builder())
    }

    fn new_with_fallback_builder(
        config: &AppConfig,
        builder: reqwest::ClientBuilder,
        fallback_builder: reqwest::ClientBuilder,
    ) -> Result<Self, String> {
        let proxy = match config.filter_proxy_mode {
            FilterProxyMode::Direct => "",
            FilterProxyMode::System => config.filter_system_proxy_url.trim(),
            FilterProxyMode::Custom => config.filter_proxy_url.trim(),
        };
        let direct = proxy.is_empty();
        let client = build_filter_http_client(builder, (!direct).then_some(proxy))?;
        // 后台系统服务无法实时感知桌面端用户关闭系统代理；仅在“跟随系统代理”模式下
        // 预建带同等公网 SSRF 防护的直连兜底客户端，显式“自定义代理”绝不静默绕过。
        let fallback_direct = if config.filter_proxy_mode == FilterProxyMode::System && !direct {
            Some(build_filter_http_client(fallback_builder, None)?)
        } else {
            None
        };
        Ok(Self {
            client,
            direct,
            fallback_direct,
            system_proxy_unreachable: AtomicBool::new(false),
            allow_http: config.allow_insecure_http,
        })
    }

    #[cfg(test)]
    fn validate_target(&self, url: &Url) -> Result<(), String> {
        self.validate_target_with_mode(url, self.direct)
    }

    fn validate_target_with_mode(&self, url: &Url, direct: bool) -> Result<(), String> {
        if !(url.scheme() == "https" || self.allow_http && url.scheme() == "http") {
            return Err("清单目标协议不受允许".into());
        }
        let host = url.host_str().ok_or("清单地址缺少主机名")?;
        if direct
            && let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>()
            && !public_filter_ip(ip)
        {
            return Err("清单直连目标必须为公网 IP".into());
        }
        Ok(())
    }

    async fn download(
        &self,
        raw: &str,
        max_bytes: u64,
        cancelled: &AtomicBool,
    ) -> Result<String, String> {
        if let Some(fallback) = self.fallback_direct.as_ref()
            && self.system_proxy_unreachable.load(Ordering::Acquire)
        {
            return self
                .download_with_client(fallback, true, raw, max_bytes, cancelled)
                .await
                .map_err(DownloadError::into_message);
        }

        match self
            .download_with_client(&self.client, self.direct, raw, max_bytes, cancelled)
            .await
        {
            Ok(content) => Ok(content),
            Err(DownloadError::ProxyConnect {
                message: proxy_error,
                endpoint_dead,
            }) => {
                let Some(fallback) = self.fallback_direct.as_ref() else {
                    return Err(proxy_error);
                };
                if endpoint_dead {
                    self.system_proxy_unreachable.store(true, Ordering::Release);
                }
                if cancelled.load(Ordering::Acquire) {
                    return Err("清单下载已取消".into());
                }
                self.download_with_client(fallback, true, raw, max_bytes, cancelled)
                    .await
                    .map_err(|direct_error| {
                        format!(
                            "系统代理连接失败（{proxy_error}），自动回退直连仍失败：{}",
                            direct_error.into_message()
                        )
                    })
            }
            Err(DownloadError::Other(message)) => Err(message),
        }
    }

    async fn download_with_client(
        &self,
        client: &reqwest::Client,
        direct: bool,
        raw: &str,
        max_bytes: u64,
        cancelled: &AtomicBool,
    ) -> Result<String, DownloadError> {
        let mut url = Url::parse(raw.trim())
            .map_err(|e| DownloadError::Other(format!("清单地址无效：{e}")))?;
        for hop in 0..=MAX_REDIRECTS {
            self.validate_target_with_mode(&url, direct)
                .map_err(DownloadError::Other)?;
            let mut response = client.get(url.clone()).send().await.map_err(|e| {
                let message = format!("下载失败：{e}");
                if !direct && is_system_proxy_connect_error(&e) {
                    DownloadError::ProxyConnect {
                        message,
                        endpoint_dead: is_proxy_endpoint_dead(&e),
                    }
                } else {
                    DownloadError::Other(message)
                }
            })?;
            if matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                if hop == MAX_REDIRECTS {
                    return Err(DownloadError::Other("清单重定向超过 5 次".into()));
                }
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .ok_or_else(|| DownloadError::Other("清单重定向缺少有效 Location".into()))?;
                url = url
                    .join(location)
                    .map_err(|e| DownloadError::Other(format!("清单重定向地址无效：{e}")))?;
                continue;
            }
            if !response.status().is_success() {
                return Err(DownloadError::Other(format!(
                    "清单服务器返回错误：{}",
                    response.status()
                )));
            }
            validate_filter_response_headers(&response, max_bytes).map_err(DownloadError::Other)?;
            let mut content = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| DownloadError::Other(format!("读取清单内容失败：{e}")))?
            {
                if cancelled.load(Ordering::Acquire) {
                    return Err(DownloadError::Other("清单下载已取消".into()));
                }
                if (content.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
                    return Err(DownloadError::Other(format!(
                        "清单解压后大小超过限制 {} MB",
                        bytes_to_mb_ceil(max_bytes)
                    )));
                }
                content.extend_from_slice(&chunk);
            }
            return Ok(String::from_utf8_lossy(&content).into_owned());
        }
        unreachable!("达到重定向上限时已返回")
    }
}

async fn wait_for_cancel(cancelled: &AtomicBool) {
    while !cancelled.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn process_filter_download(
    data_dir: &Path,
    runtime: &tokio::runtime::Runtime,
    downloader: &FilterDownloader,
    job: &FilterDownloadJob,
    max_size_mb: u32,
    cancelled: &AtomicBool,
) -> Option<FilterDownloadOutcome> {
    let download_started = Instant::now();
    let result = runtime.block_on(async {
        let download =
            downloader.download(&job.url, u64::from(max_size_mb) * BYTES_PER_MIB, cancelled);
        tokio::select! {
            biased;
            _ = wait_for_cancel(cancelled) => None,
            result = tokio::time::timeout(FILTER_TOTAL_TIMEOUT, download) =>
                Some(result.unwrap_or_else(|_| Err("清单下载超时".into()))),
        }
    })?;
    if cancelled.load(Ordering::Acquire) {
        return None;
    }
    let summary = match result {
        Ok(content) => {
            let summary = dns::summarize_rules(&content);
            if cancelled.load(Ordering::Acquire) {
                return None;
            }
            config::write_filter_cache(data_dir, &job.id, &content).map(|()| summary)
        }
        Err(error) => Err(error),
    };
    let outcome = if summary.is_ok() { "成功" } else { "失败" };
    crate::performance::log_service(
        "远程清单更新",
        &format!("{}（{outcome}）", job.name),
        download_started,
    );
    Some(FilterDownloadOutcome {
        config_index: job.config_index,
        summary,
    })
}

fn validate_filter_response_headers(
    response: &reqwest::Response,
    max_bytes: u64,
) -> Result<(), String> {
    if let Some(content_length) = response.headers().get(CONTENT_LENGTH)
        && let Ok(content_length) = content_length.to_str()
        && let Ok(content_length) = content_length.parse::<u64>()
        && content_length > max_bytes
    {
        return Err(format!(
            "清单大小 {} MB 超过限制 {} MB",
            bytes_to_mb_ceil(content_length),
            bytes_to_mb_ceil(max_bytes)
        ));
    }

    if let Some(content_type) = response.headers().get(CONTENT_TYPE) {
        let content_type = content_type
            .to_str()
            .map_err(|_| "服务器返回了无效的 Content-Type".to_string())?;
        if !is_allowed_filter_content_type(content_type) {
            return Err(format!("清单 Content-Type 不受信任：{content_type}"));
        }
    }

    Ok(())
}

fn is_allowed_filter_content_type(content_type: &str) -> bool {
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    matches!(
        media_type.as_str(),
        "application/octet-stream" | "application/x-adblock-plus" | "application/adblock"
    ) || (media_type.starts_with("text/") && media_type != "text/html")
}

fn bytes_to_mb_ceil(bytes: u64) -> u64 {
    bytes.saturating_add(BYTES_PER_MIB - 1) / BYTES_PER_MIB
}

fn unix_now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::{
        bytes_to_mb_ceil, collect_download_jobs, has_due_filters, is_allowed_filter_content_type,
        is_filter_due,
    };
    use crate::config::{AppConfig, FilterSubscription};

    fn filter_with(id: &str, enabled: bool) -> FilterSubscription {
        FilterSubscription {
            id: id.to_string(),
            name: id.to_string(),
            url: format!("https://example.invalid/{id}.txt"),
            enabled,
            ..FilterSubscription::default()
        }
    }

    fn read_headers(stream: &std::net::TcpStream) {
        use std::io::{BufRead, BufReader};
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .unwrap();
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            if stream.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
    }

    fn fixture_downloader(address: std::net::SocketAddr) -> super::FilterDownloader {
        let config = AppConfig {
            allow_insecure_http: true,
            filter_proxy_mode: crate::config::FilterProxyMode::Direct,
            ..Default::default()
        };
        // 仅给起始测试主机固定地址，后续跳转仍走生产校验。
        super::FilterDownloader::new(
            &config,
            reqwest::Client::builder().resolve("fixture.test", address),
        )
        .unwrap()
    }

    #[test]
    fn direct_subscriptions_reject_private_literals_and_mixed_dns_answers() {
        let config = AppConfig::default();
        let downloader = super::FilterDownloader::new(&config, reqwest::Client::builder()).unwrap();
        for host in [
            "127.0.0.1",
            "10.1.1.1",
            "169.254.3.4",
            "0.0.0.0",
            "224.0.0.1",
            "[::1]",
            "[::]",
            "[ff02::1]",
            "[fe80::1]",
            "[fd00::3]",
            "[::ffff:192.168.1.1]",
        ] {
            let url = reqwest::Url::parse(&format!("https://{host}/list")).unwrap();
            assert!(downloader.validate_target(&url).is_err(), "{host}");
        }
        let public = "1.1.1.1:443".parse().unwrap();
        assert!(
            super::checked_addresses(vec![public, "192.168.0.1:443".parse().unwrap()]).is_err()
        );
        assert!(super::checked_addresses(vec![]).is_err());
        assert_eq!(
            super::checked_addresses(vec![public])
                .unwrap()
                .collect::<Vec<_>>(),
            [public]
        );
        let source = reqwest::Url::parse("https://list.example/rules").unwrap();
        for target in [
            "http://list.example/rules",
            "file:///rules",
            "ftp://list.example/rules",
        ] {
            assert!(
                downloader
                    .validate_target(&source.join(target).unwrap())
                    .is_err()
            );
        }
    }

    #[test]
    fn subscription_redirect_to_loopback_is_rejected_before_connect() {
        use std::{io::Write, net::TcpListener, sync::atomic::AtomicBool, thread};
        let initial = TcpListener::bind("127.0.0.1:0").unwrap();
        let forbidden = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = initial.local_addr().unwrap();
        let target = forbidden.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = initial.accept().unwrap();
            read_headers(&stream);
            write!(stream,"HTTP/1.1 302 Found\r\nLocation: http://{target}/list\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let url = format!("http://fixture.test:{}/start", address.port());
        let error = runtime
            .block_on(fixture_downloader(address).download(&url, 1024, &AtomicBool::new(false)))
            .unwrap_err();
        assert!(error.contains("公网"), "{error}");
        server.join().unwrap();
        forbidden.set_nonblocking(true).unwrap();
        assert_eq!(
            forbidden.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn subscription_allows_five_relative_redirects_and_refuses_sixth() {
        use std::{io::Write, net::TcpListener, sync::atomic::AtomicBool, thread};
        for redirects in [5, 6] {
            let initial = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = initial.local_addr().unwrap();
            let server = thread::spawn(move || {
                for hop in 0..=5 {
                    let (mut stream, _) = initial.accept().unwrap();
                    read_headers(&stream);
                    if hop < redirects {
                        write!(stream,"HTTP/1.1 307 Temporary Redirect\r\nLocation: /list/{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",hop+1).unwrap();
                    } else {
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").unwrap();
                    }
                }
            });
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let url = format!("http://fixture.test:{}/start", address.port());
            let result = runtime.block_on(fixture_downloader(address).download(
                &url,
                1024,
                &AtomicBool::new(false),
            ));
            if redirects == 5 {
                assert_eq!(result.unwrap(), "ok");
            } else {
                assert!(result.unwrap_err().contains("5 次"));
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn cancelling_stalled_filter_body_keeps_cached_rules_and_metadata() {
        use std::{
            io::Write,
            net::TcpListener,
            sync::{
                atomic::{AtomicBool, Ordering},
                mpsc,
            },
            thread,
            time::Duration,
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let (started, reading) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            read_headers(&stream);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10000\r\n\r\nold").unwrap();
            started.send(()).unwrap();
            let _ = wait.recv_timeout(Duration::from_secs(8));
        });
        let mut config = AppConfig {
            allow_insecure_http: true,
            filter_proxy_mode: crate::config::FilterProxyMode::Custom,
            filter_proxy_url: format!("http://{address}"),
            filters: vec![filter_with("fixture", true)],
            ..Default::default()
        };
        config.filters[0].url = "http://fixture.test/list".into();
        let dir = tempfile::tempdir().unwrap();
        crate::config::write_filter_cache(dir.path(), "fixture", "old rules").unwrap();
        let cancel = AtomicBool::new(false);
        thread::scope(|scope| {
            let download = scope
                .spawn(|| super::update_enabled_filters(dir.path(), &mut config, &cancel, |_| {}));
            reading.recv_timeout(Duration::from_secs(5)).unwrap();
            cancel.store(true, Ordering::Release);
            let report = download.join().unwrap().unwrap();
            assert_eq!((report.updated, report.failed, report.cancelled), (0, 0, 1));
            release.send(()).expect("取消应在服务端关闭响应前完成");
        });
        assert_eq!(config.filters[0].last_updated, None);
        assert_eq!(config.filters[0].last_error, None);
        assert_eq!(
            crate::config::read_filter_cache(dir.path(), "fixture")
                .unwrap()
                .as_deref(),
            Some("old rules")
        );
        server.join().unwrap();
    }

    #[test]
    fn selected_update_only_downloads_chosen_enabled_filters() {
        let config = AppConfig {
            filters: vec![
                filter_with("a", true),
                filter_with("b", true),
                filter_with("c", false),
            ],
            ..AppConfig::default()
        };
        let chosen = ["b".to_string(), "c".to_string()];

        let jobs =
            collect_download_jobs(&config, |filter| chosen.iter().any(|id| id == &filter.id));

        // 选中但未启用的 c 不下载，没选中的 a 也不动。
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].id, "b");
        // config_index 必须是原数组下标，回写结果才不会串行。
        assert_eq!(jobs[0].config_index, 1);
    }

    #[test]
    fn full_update_downloads_every_enabled_filter() {
        let config = AppConfig {
            filters: vec![
                filter_with("a", true),
                filter_with("b", false),
                filter_with("c", true),
            ],
            ..AppConfig::default()
        };

        let jobs = collect_download_jobs(&config, |_| true);

        assert_eq!(
            jobs.iter().map(|job| job.id.as_str()).collect::<Vec<_>>(),
            vec!["a", "c"],
        );
    }

    #[test]
    fn allows_plain_filter_content_types() {
        assert!(is_allowed_filter_content_type("text/plain; charset=utf-8"));
        assert!(is_allowed_filter_content_type("application/octet-stream"));
        assert!(is_allowed_filter_content_type("application/x-adblock-plus"));
    }

    #[test]
    fn rejects_html_filter_content_type() {
        assert!(!is_allowed_filter_content_type("text/html; charset=utf-8"));
        assert!(!is_allowed_filter_content_type("application/json"));
    }

    #[test]
    fn formats_size_limit_with_ceiling_mebibytes() {
        assert_eq!(bytes_to_mb_ceil(1), 1);
        assert_eq!(bytes_to_mb_ceil(1024 * 1024), 1);
        assert_eq!(bytes_to_mb_ceil(1024 * 1024 + 1), 2);
    }

    #[test]
    fn determines_filter_due_time_from_last_successful_update() {
        let now = 100_000;
        let interval = 6 * 3600;
        let mut filter = FilterSubscription::default();

        assert!(is_filter_due(&filter, now, interval));

        filter.last_updated = Some(now - interval + 1);
        assert!(!is_filter_due(&filter, now, interval));

        filter.last_updated = Some(now - interval);
        assert!(is_filter_due(&filter, now, interval));

        filter.last_updated = Some(now + 60);
        assert!(!is_filter_due(&filter, now, interval));
    }

    #[test]
    fn automatic_update_ignores_disabled_and_not_due_filters() {
        let now = 100_000;
        let mut config = AppConfig {
            filter_update_interval_hours: 6,
            filters: vec![FilterSubscription {
                enabled: false,
                last_updated: None,
                ..FilterSubscription::default()
            }],
            ..AppConfig::default()
        };

        assert!(!has_due_filters(&config, now));

        config.filters[0].enabled = true;
        config.filters[0].last_updated = Some(now - 5 * 3600);
        assert!(!has_due_filters(&config, now));

        config.filters[0].last_updated = Some(now - 6 * 3600);
        assert!(has_due_filters(&config, now));
    }

    #[test]
    fn due_update_coalesces_nearly_due_filters_only_when_one_is_actually_due() {
        let now = 200_000;
        let interval = 6 * 3600;
        let coalesce = super::FILTER_DUE_COALESCE_WINDOW_SECONDS.min(interval / 4);
        let mut due = filter_with("due", true);
        due.last_updated = Some(now - interval);
        let mut soon = filter_with("soon", true);
        soon.last_updated = Some(now - interval + 15 * 60);
        let mut fresh = filter_with("fresh", true);
        fresh.last_updated = Some(now - 3600);

        // 没有任何清单严格到期时，即将到期的清单不应提前触发。
        let not_ready = AppConfig {
            filter_update_interval_hours: 6,
            filters: vec![soon.clone(), fresh.clone()],
            ..AppConfig::default()
        };
        assert!(!has_due_filters(&not_ready, now));

        // 只要有一份严格到期，30 分钟内即将到期的清单会被合并进同一批，远未到期的保持不动。
        let ready = AppConfig {
            filter_update_interval_hours: 6,
            filters: vec![due, soon, fresh],
            ..AppConfig::default()
        };
        assert!(has_due_filters(&ready, now));
        let jobs = collect_download_jobs(&ready, |filter| {
            is_filter_due(filter, now.saturating_add(coalesce), interval)
        });
        assert_eq!(
            jobs.iter().map(|job| job.id.as_str()).collect::<Vec<_>>(),
            vec!["due", "soon"]
        );
    }

    /// 优先挑选系统临时端口段之外且实测立即返回 ConnectionRefused 的回环端口：
    /// 既在 Windows / Linux / macOS 上一致触发真实连接拒绝（`endpoint_dead = true`），
    /// 又避免高核数并发测试下与同进程其他 `TcpListener::bind("127.0.0.1:0")` 发生端口复用冲突。
    fn find_unreachable_loopback_proxy_addr() -> std::net::SocketAddr {
        use std::{
            net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
            time::Duration,
        };
        for port in [1u16, 4, 6, 9, 17, 19] {
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            if matches!(
                TcpStream::connect_timeout(&addr, Duration::from_millis(200)),
                Err(err) if err.kind() == std::io::ErrorKind::ConnectionRefused
            ) {
                return addr;
            }
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    }

    #[test]
    fn system_proxy_falls_back_to_direct_when_proxy_is_unreachable() {
        use std::{
            io::Write,
            net::TcpListener,
            sync::atomic::{AtomicBool, Ordering},
            thread,
            time::Duration,
        };

        let dead_proxy_addr = find_unreachable_loopback_proxy_addr();
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = target_listener.accept().unwrap();
                read_headers(&stream);
                stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\n||ad.test^",
                    )
                    .unwrap();
            }
        });

        let config = AppConfig {
            allow_insecure_http: true,
            filter_proxy_mode: crate::config::FilterProxyMode::System,
            filter_system_proxy_url: format!("http://{dead_proxy_addr}"),
            ..Default::default()
        };
        let downloader = super::FilterDownloader::new_with_fallback_builder(
            &config,
            reqwest::Client::builder().timeout(Duration::from_secs(15)),
            reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .resolve("fixture.test", target_addr),
        )
        .unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let url = format!("http://fixture.test:{}/list.txt", target_addr.port());

        let first = runtime
            .block_on(downloader.download(&url, 1024, &AtomicBool::new(false)))
            .unwrap();
        assert_eq!(first, "||ad.test^");
        assert!(
            downloader.system_proxy_unreachable.load(Ordering::Acquire),
            "首次确认系统代理不可达后，同批后续请求应跳过失效代理直接走兜底直连"
        );

        let second = runtime
            .block_on(downloader.download(&url, 1024, &AtomicBool::new(false)))
            .unwrap();
        assert_eq!(second, "||ad.test^");
        server.join().unwrap();
    }

    #[test]
    fn custom_proxy_does_not_bypass_to_direct_when_unreachable() {
        use std::{net::TcpListener, sync::atomic::AtomicBool, time::Duration};

        let dead_proxy_addr = find_unreachable_loopback_proxy_addr();
        let target_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        target_listener.set_nonblocking(true).unwrap();

        let config = AppConfig {
            allow_insecure_http: true,
            filter_proxy_mode: crate::config::FilterProxyMode::Custom,
            filter_proxy_url: format!("http://{dead_proxy_addr}"),
            ..Default::default()
        };
        let downloader = super::FilterDownloader::new_with_fallback_builder(
            &config,
            reqwest::Client::builder().timeout(Duration::from_secs(15)),
            reqwest::Client::builder()
                .timeout(Duration::from_secs(15))
                .resolve("fixture.test", target_addr),
        )
        .unwrap();
        assert!(downloader.fallback_direct.is_none());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let url = format!("http://fixture.test:{}/list.txt", target_addr.port());
        let error = runtime
            .block_on(downloader.download(&url, 1024, &AtomicBool::new(false)))
            .unwrap_err();
        assert!(error.contains("下载失败"), "{error}");
        assert_eq!(
            target_listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn custom_proxy_accepts_socks5_and_socks5h_schemes() {
        for proxy in [
            "socks5://127.0.0.1:7897",
            "socks5h://127.0.0.1:7897",
            "http://127.0.0.1:7897",
            "https://proxy.example:8443",
        ] {
            let config = AppConfig {
                filter_proxy_mode: crate::config::FilterProxyMode::Custom,
                filter_proxy_url: proxy.to_string(),
                ..Default::default()
            };
            config.validate().unwrap_or_else(|e| panic!("{proxy}: {e}"));
            super::FilterDownloader::new(&config, reqwest::Client::builder())
                .unwrap_or_else(|e| panic!("{proxy}: {e}"));
        }

        let invalid = AppConfig {
            filter_proxy_mode: crate::config::FilterProxyMode::Custom,
            filter_proxy_url: "ftp://127.0.0.1:21".to_string(),
            ..Default::default()
        };
        assert!(invalid.validate().is_err());
    }
}
