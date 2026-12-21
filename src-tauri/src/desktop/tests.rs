use std::{
    fs,
    net::{Ipv4Addr, TcpListener},
    time::{SystemTime, UNIX_EPOCH},
};

use super::platform::proxy_url_from_setting;
use crate::{config::AppConfig, service_core};
use crate::{config::FilterSubscription, database::Database, service_core::AppState};
use std::sync::Arc;

/// TCP 端口空闲不代表同号 UDP 端口也空闲，而 DNS 服务要同时监听两者。
/// 这里探测到一个双协议都能绑的端口再交给测试，避免偶发 WSAEACCES。
fn free_dns_port() -> u16 {
    for _ in 0..32 {
        let Ok(probe) = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)) else {
            continue;
        };
        let Ok(port) = probe.local_addr().map(|addr| addr.port()) else {
            continue;
        };
        drop(probe);
        let udp = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port));
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, port));
        if udp.is_ok() && tcp.is_ok() {
            return port;
        }
    }
    panic!("找不到 UDP 与 TCP 同时空闲的端口");
}

#[test]
fn parses_windows_system_proxy_settings() {
    assert_eq!(
        proxy_url_from_setting("http=127.0.0.1:7897;https=127.0.0.1:7898"),
        Some("http://127.0.0.1:7898".into())
    );
    assert_eq!(
        proxy_url_from_setting("socks=127.0.0.1:7897"),
        Some("socks5h://127.0.0.1:7897".into())
    );
    assert_eq!(
        proxy_url_from_setting("127.0.0.1:7897"),
        Some("http://127.0.0.1:7897".into())
    );
    assert_eq!(proxy_url_from_setting("  "), None);
}

#[test]
fn unrelated_config_change_does_not_rebuild_filter_runtime() {
    let previous = AppConfig::default();
    let mut next = previous.clone();
    next.launch_at_startup = !next.launch_at_startup;
    next.query_log_retention_hours = 24;

    assert!(!service_core::filter_runtime_changed(&previous, &next));
    assert!(!service_core::needs_dns_restart(&previous, &next));
}

#[test]
fn dashboard_statistics_range_preserves_explicit_lifetime_request() {
    assert_eq!(
        service_core::resolve_statistics_hours(None, 30 * 24),
        30 * 24
    );
    assert_eq!(service_core::resolve_statistics_hours(Some(0), 30 * 24), 0);
    assert_eq!(
        service_core::resolve_statistics_hours(Some(30 * 24), 7 * 24),
        7 * 24
    );
    assert_eq!(
        service_core::resolve_statistics_hours(Some(u32::MAX), 0),
        crate::config::MAX_STATISTICS_RETENTION_HOURS,
    );
}

#[test]
fn filtering_config_change_rebuilds_filter_runtime() {
    let previous = AppConfig::default();
    for next in [
        AppConfig {
            dns_rewrites: "nas.lan 192.168.1.10".into(),
            ..previous.clone()
        },
        AppConfig {
            client_filtering_rules: "192.168.1.50 => bypass".into(),
            ..previous.clone()
        },
    ] {
        assert!(service_core::filter_runtime_changed(&previous, &next));
        assert!(!service_core::needs_dns_restart(&previous, &next));
    }
}

#[test]
fn response_protection_changes_are_hot_swapped() {
    let previous = AppConfig::default();
    for next in [
        AppConfig {
            blocking_response_ttl: 120,
            ..previous.clone()
        },
        AppConfig {
            rebinding_allowed_domains: "router.example".into(),
            ..previous.clone()
        },
        AppConfig {
            cname_cloaking_enabled: false,
            ..previous.clone()
        },
    ] {
        assert!(service_core::filter_runtime_changed(&previous, &next));
        assert!(!service_core::needs_dns_restart(&previous, &next));
    }
}

#[test]
fn cache_settings_changes_restart_dns_runtime() {
    let previous = AppConfig::default();
    for next in [
        AppConfig {
            dns_cache_prefetch_hit_threshold: 20,
            ..previous.clone()
        },
        AppConfig {
            dns_cache_optimistic_max_stale_seconds: 3600,
            ..previous.clone()
        },
    ] {
        assert!(!service_core::filter_runtime_changed(&previous, &next));
        assert!(service_core::needs_dns_restart(&previous, &next));
    }
}

#[test]
fn private_reverse_setting_restarts_dns_runtime() {
    let previous = AppConfig::default();
    let next = AppConfig {
        private_reverse_dns_enabled: !previous.private_reverse_dns_enabled,
        ..previous.clone()
    };

    assert!(!service_core::filter_runtime_changed(&previous, &next));
    assert!(service_core::needs_dns_restart(&previous, &next));
}

#[test]
fn configured_summary_uses_filter_metadata_without_reading_cache() {
    let config = AppConfig {
        filters: vec![FilterSubscription {
            block_rule_count: 12,
            allow_rule_count: 3,
            ignored_rule_count: 2,
            ignored_comment_count: 1,
            ignored_regex_count: 1,
            ..FilterSubscription::default()
        }],
        blacklist: "||custom.example^".into(),
        ..AppConfig::default()
    };

    let summary = service_core::configured_rule_summary(&config);
    assert_eq!(summary.block_rules, 13);
    assert_eq!(summary.allow_rules, 3);
    assert_eq!(summary.ignored_rules, 2);
}

/// 实测真实规模清单下"保存配置"（规则未变的热替换）的等待时间。默认跳过：
///   $env:DNSBLACKHOLE_BENCH_DIR="<含 filters 子目录的数据目录>"
///   cargo test --release --lib measures_real_scale_hot_swap -- --ignored --nocapture
#[test]
#[ignore]
fn measures_real_scale_hot_swap_save() {
    let _rule_load_guard = crate::dns::RULE_LOAD_TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let data_dir = std::path::PathBuf::from(
        std::env::var("DNSBLACKHOLE_BENCH_DIR")
            .expect("需要设置 DNSBLACKHOLE_BENCH_DIR 指向含 filters 子目录的数据目录"),
    );
    let mut filters: Vec<_> = fs::read_dir(crate::storage::filters_dir(&data_dir))
        .expect("filters 目录应可读")
        .filter_map(|entry| {
            let path = entry.ok()?.path();
            if path.extension().and_then(|ext| ext.to_str()) != Some("txt") {
                return None;
            }
            let id = path.file_stem()?.to_string_lossy().into_owned();
            Some(FilterSubscription {
                name: id.clone(),
                // 实测只读本地缓存文件，地址仅用于通过配置校验
                url: format!("https://filters.invalid/{id}.txt"),
                id,
                enabled: true,
                ..FilterSubscription::default()
            })
        })
        .collect();
    filters.sort_by(|left, right| left.id.cmp(&right.id));
    assert!(!filters.is_empty(), "filters 目录里没有 .txt 清单");

    let port = free_dns_port();
    let base = AppConfig {
        listen_host: Ipv4Addr::LOCALHOST.to_string(),
        listen_port: port,
        listen_ipv6: false,
        upstream_dns: "127.0.0.1:9".into(),
        fallback_dns: String::new(),
        query_log_enabled: false,
        blacklist: String::new(),
        filters,
        ..AppConfig::default()
    };
    let database = Arc::new(Database::open_in_memory().unwrap());
    let state = AppState::new(base.clone(), database, data_dir.clone(), data_dir.clone());
    state.start_current().expect("DNS 应能启动");

    const ROUNDS: usize = 3;
    fn measure(rounds: usize, mut run: impl FnMut(usize) -> u128) -> Vec<u128> {
        (0..rounds).map(&mut run).collect()
    }
    fn median(values: &[u128]) -> u128 {
        let mut sorted = values.to_vec();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    }

    // 场景一：改 DNS 重写。规则内容没变，是最常见的保存动作。
    // forget_active_rules 复现优化前"内存里的编译结果用不上"的条件。
    let mut prev = base.clone();
    let rewrite_before = measure(ROUNDS, |round| {
        let mut next = prev.clone();
        next.dns_rewrites = format!("nas-before{round}.lan 192.168.1.10");
        crate::dns::forget_active_rules();
        let started = std::time::Instant::now();
        assert!(state.try_hot_swap(&prev, &next).expect("热替换应成功"));
        let elapsed = started.elapsed().as_millis();
        prev = next;
        elapsed
    });
    let rewrite_after = measure(ROUNDS, |round| {
        let mut next = prev.clone();
        next.dns_rewrites = format!("nas-after{round}.lan 192.168.1.11");
        let started = std::time::Instant::now();
        assert!(state.try_hot_swap(&prev, &next).expect("热替换应成功"));
        let elapsed = started.elapsed().as_millis();
        prev = next;
        elapsed
    });

    // 场景二：改自定义规则。优化前 blacklist 参与整份指纹，缓存必然失效，
    // 要重编全部清单规则；现在清单指纹不含 blacklist，缓存依旧可用。
    // clear_rule_cache 复现"缓存对新指纹无效"这一优化前的等效条件。
    let custom_before = measure(ROUNDS, |round| {
        let mut next = prev.clone();
        next.blacklist = format!("||before-{round}.example^");
        crate::dns::clear_rule_cache(&data_dir).expect("规则缓存应可清理");
        let started = std::time::Instant::now();
        assert!(state.try_hot_swap(&prev, &next).expect("热替换应成功"));
        let elapsed = started.elapsed().as_millis();
        prev = next;
        elapsed
    });
    let custom_after = measure(ROUNDS, |round| {
        let domain = format!("after-{round}.example");
        let mut next = prev.clone();
        next.blacklist = format!("||{domain}^");
        let started = std::time::Instant::now();
        assert!(state.try_hot_swap(&prev, &next).expect("热替换应成功"));
        let elapsed = started.elapsed().as_millis();
        prev = next;
        elapsed
    });

    // 场景三：重启路径（改上游/监听/缓存走这里）。停止旧实例前先保活，
    // 规则未变时同样复用内存。注意这一项还包含 DNS 工作线程 join 的时间，
    // 与规则加载无关且抖动较大，规则部分看日志里的"规则加载"。
    let restart = measure(ROUNDS, |_| {
        let started = std::time::Instant::now();
        state.start_current().expect("DNS 应能重启");
        started.elapsed().as_millis()
    });

    let summary = state.status(false).summary;
    println!("\n===== 保存配置端到端实测（{ROUNDS} 轮取中位）=====");
    println!(
        "清单 {} 份，生效拦截规则 {} 条",
        prev.filters.len(),
        summary.block_rules
    );
    println!("【改 DNS 重写等·规则未变】优化点 1");
    println!(
        "  优化前（回磁盘反序列化）：{:>6} ms   {rewrite_before:?}",
        median(&rewrite_before)
    );
    println!(
        "  优化后（复用内存）：      {:>6} ms   {rewrite_after:?}",
        median(&rewrite_after)
    );
    println!("【改自定义规则】优化点 2");
    println!(
        "  优化前（重编全部清单）：  {:>6} ms   {custom_before:?}",
        median(&custom_before)
    );
    println!(
        "  优化后（缓存+增量合并）： {:>6} ms   {custom_after:?}",
        median(&custom_after)
    );
    println!("【重启路径·含线程 join 抖动】");
    println!(
        "  优化后：                  {:>6} ms   {restart:?}",
        median(&restart)
    );

    state.stop_current().unwrap();
}

#[test]
fn filter_state_can_be_hot_swapped_without_restarting_server() {
    // 规则加载的内存复用记录是进程级单例，与 rule_cache 的测试串行执行
    let _rule_load_guard = crate::dns::RULE_LOAD_TEST_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let port = free_dns_port();
    let previous = AppConfig {
        listen_host: Ipv4Addr::LOCALHOST.to_string(),
        listen_port: port,
        listen_ipv6: false,
        upstream_dns: "127.0.0.1:9".into(),
        fallback_dns: String::new(),
        query_log_enabled: false,
        ..AppConfig::default()
    };
    let database = Arc::new(Database::open_in_memory().unwrap());
    let data_dir = std::env::temp_dir().join(format!(
        "dnsblackhole-hot-swap-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&data_dir).unwrap();
    let state = AppState::new(previous.clone(), database, data_dir.clone(), data_dir);
    state.start_current().unwrap();

    let mut next = previous.clone();
    next.blacklist = "||example.org^".into();
    assert!(state.try_hot_swap(&previous, &next).unwrap());
    assert_eq!(state.status(false).summary.block_rules, 1);
    assert!(!state.server_needs_start().unwrap());

    state.stop_current().unwrap();
    fs::remove_dir_all(&state.data_dir).unwrap();
}
