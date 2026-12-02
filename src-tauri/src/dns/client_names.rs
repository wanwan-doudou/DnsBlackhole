use super::{
    diagnostics::build_query,
    protocol::summarize_response,
    stats::DnsStats,
    trace::ptr_name,
    upstream::{RuntimeUpstream, UpstreamTraffic, forward_query},
    upstream_routes::matches_domain,
};
use crate::config::{AppConfig, DomainUpstreamRuleSpec, UpstreamMode, UpstreamServer};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, atomic::AtomicUsize},
    time::{Duration, Instant},
};

pub(crate) struct PtrResolvers {
    domains: Vec<DomainUpstreamRuleSpec>,
    global: Vec<UpstreamServer>,
    listen: Vec<SocketAddr>,
    local: std::collections::BTreeSet<IpAddr>,
}
impl PtrResolvers {
    pub(crate) fn from_config(c: &AppConfig) -> Result<Self, String> {
        Ok(Self {
            domains: c.domain_upstream_rule_specs()?,
            global: c.upstream_servers()?,
            listen: c.listen_socket_addrs()?,
            local: crate::platform::local_ips()?,
        })
    }
    pub(crate) fn resolver(&self, ip: IpAddr) -> Option<SocketAddr> {
        let name = ptr_name(ip);
        let rule = self
            .domains
            .iter()
            .filter(|r| matches_domain(&name, &r.pattern, r.include_subdomains))
            .max_by_key(|r| (r.pattern.len(), !r.include_subdomains));
        let servers = rule.map_or(self.global.as_slice(), |r| r.upstreams.as_slice());
        // 从已配置列表中只选可直接连接的私网 IP。域名、加密端点和备用上游都不会触发解析或回退。
        servers.iter().find_map(|s| {
            let UpstreamServer::Udp(addr) = s else {
                return None;
            };
            let ip = addr.ip().to_canonical();
            let private = match ip {
                IpAddr::V4(v) => v.is_private() || v.is_loopback() || v.is_link_local(),
                IpAddr::V6(v) => {
                    v.is_unique_local() || v.is_loopback() || v.is_unicast_link_local()
                }
            };
            let own = self.listen.iter().any(|l| {
                l.port() == addr.port()
                    && (l.ip() == ip
                        || l.ip().is_unspecified()
                            && l.is_ipv4() == ip.is_ipv4()
                            && (ip.is_loopback() || self.local.contains(&ip)))
            });
            (private && !own).then_some(*addr)
        })
    }
}

type Key = (IpAddr, SocketAddr);
enum Entry {
    Pending,
    Ready(Instant, Option<String>),
}
#[derive(Default)]
pub(crate) struct PtrCache {
    entries: Arc<Mutex<HashMap<Key, Entry>>>,
}
impl PtrCache {
    pub(crate) fn lookup(&self, ip: IpAddr, server: SocketAddr) -> Option<String> {
        let key = (ip, server);
        let mut cache = self.entries.lock().ok()?;
        if let Some(Entry::Ready(expires, name)) = cache.get(&key)
            && *expires > Instant::now()
        {
            return name.clone();
        }
        if matches!(cache.get(&key), Some(Entry::Pending))
            || cache
                .values()
                .filter(|v| matches!(v, Entry::Pending))
                .take(4)
                .count()
                == 4
        {
            return None;
        }
        cache.retain(
            |_, entry| !matches!(entry,Entry::Ready(expires,_) if *expires<=Instant::now()),
        );
        if cache.len() >= 1024 {
            let oldest = cache
                .iter()
                .filter_map(|(k, v)| {
                    if let Entry::Ready(t, _) = v {
                        Some((*t, *k))
                    } else {
                        None
                    }
                })
                .min()?
                .1;
            cache.remove(&oldest);
        }
        cache.insert(key, Entry::Pending);
        drop(cache);
        let entries = self.entries.clone();
        let worker = std::thread::Builder::new()
            .name("client-ptr".into())
            .spawn(move || {
                let found = resolve(ip, server);
                let ttl = found.as_ref().map_or(30, |r| r.1.clamp(1, 3600));
                if let Ok(mut cache) = entries.lock() {
                    cache.insert(
                        key,
                        Entry::Ready(
                            Instant::now() + Duration::from_secs(ttl.into()),
                            found.map(|r| r.0),
                        ),
                    );
                }
            });
        if let Err(error) = worker {
            eprintln!("启动客户端反查任务失败：{error}");
            if let Ok(mut cache) = self.entries.lock() {
                cache.remove(&key);
            }
        }
        None
    }
}
fn resolve(ip: IpAddr, server: SocketAddr) -> Option<(String, u32)> {
    let packet = build_query(&ptr_name(ip), 12).ok()?;
    let upstream = RuntimeUpstream::new_with_dnssec(UpstreamServer::Udp(server), &[], false);
    let answer = forward_query(
        &packet,
        &[upstream],
        &UpstreamMode::LoadBalance,
        &AtomicUsize::new(0),
        Instant::now() + Duration::from_secs(2),
        &Arc::new(Mutex::new(DnsStats::default())),
        &Arc::new(UpstreamTraffic::default()),
    )
    .ok()?;
    let result = summarize_response(&answer.response)?;
    if result.code != 0 {
        return None;
    }
    result.answers.into_iter().find_map(|r| {
        (r.record_type == 12)
            .then(|| crate::config::normalize_hostname(&r.value).map(|s| (s, r.ttl)))
            .flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ptr_destinations_are_private_ip_literals_and_fallback_is_never_consulted() {
        let ip = "192.168.1.33".parse().unwrap();
        let mut c = AppConfig {
            listen_host: "0.0.0.0".into(),
            listen_port: 53,
            fallback_dns: "192.168.7.2".into(),
            ..Default::default()
        };
        for target in [
            "8.8.8.8",
            "2606:4700:4700::1111",
            "https://dns.google/dns-query",
            "tls://dns.quad9.net",
            "quic://dns.example",
            "resolver.lan:53",
            "127.0.0.1:53",
        ] {
            c.upstream_dns = target.into();
            assert_eq!(
                PtrResolvers::from_config(&c).unwrap().resolver(ip),
                None,
                "{target}"
            );
        }
        c.upstream_dns = "1.1.1.1\n192.168.7.2".into();
        assert_eq!(
            PtrResolvers::from_config(&c).unwrap().resolver(ip),
            Some("192.168.7.2:53".parse().unwrap())
        );
        c.domain_upstream_rules = "*.168.192.in-addr.arpa => https://dns.google/dns-query".into();
        assert_eq!(PtrResolvers::from_config(&c).unwrap().resolver(ip), None);
        c.domain_upstream_rules = "*.168.192.in-addr.arpa => 127.0.0.1:5353".into();
        assert_eq!(
            PtrResolvers::from_config(&c).unwrap().resolver(ip),
            Some("127.0.0.1:5353".parse().unwrap())
        );
    }
    #[test]
    fn local_ptr_lookup_returns_while_pending_then_serves_the_cached_name() {
        use crate::dns::{
            protocol::{BlockingPolicy, build_dnsrewrite_response, parse_query},
            rules::DnsRewriteAction,
        };
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let server = socket.local_addr().unwrap();
        let ip = "192.168.1.23".parse().unwrap();
        let cache = PtrCache::default();
        assert!(cache.lookup(ip, server).is_none());
        assert!(cache.lookup(ip, server).is_none());
        let mut packet = [0; 512];
        let (size, addr) = socket.recv_from(&mut packet).unwrap();
        let query = &packet[..size];
        let q = parse_query(query).unwrap().question;
        assert_eq!(q.domain, "23.1.168.192.in-addr.arpa");
        let reply = build_dnsrewrite_response(
            query,
            &q,
            &DnsRewriteAction::Record {
                rtype: 12,
                value: "desktop.home.arpa".into(),
            },
            &BlockingPolicy::from_config(&AppConfig::default()),
        );
        socket.send_to(&reply, addr).unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(name) = cache.lookup(ip, server) {
                assert_eq!(name, "desktop.home.arpa");
                break;
            }
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            cache.lookup(ip, server).as_deref(),
            Some("desktop.home.arpa")
        );
        socket.set_nonblocking(true).unwrap();
        assert_eq!(
            socket.recv_from(&mut packet).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
