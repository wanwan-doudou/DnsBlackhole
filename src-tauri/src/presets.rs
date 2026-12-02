#![cfg_attr(
    all(
        feature = "desktop",
        not(feature = "system-service"),
        any(target_os = "linux", target_os = "macos")
    ),
    allow(dead_code)
)]

use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
pub(crate) struct PresetCatalog {
    filters: Vec<FilterPresetItem>,
    upstreams: Vec<UpstreamPresetItem>,
}
#[derive(Deserialize, Serialize)]
struct FilterPresetItem {
    id: String,
    name: String,
    category: String,
    url: String,
    homepage: String,
    description: String,
    recommended: bool,
}
#[derive(Deserialize, Serialize)]
struct UpstreamPresetItem {
    id: String,
    name: String,
    protocol: String,
    address: String,
    bootstrap: Vec<String>,
    region: String,
    privacy_note: String,
}

pub(crate) fn catalog() -> PresetCatalog {
    let filters = crate::config::default_filters()
        .into_iter()
        .map(|filter| {
            let (category, homepage, description) = match filter.id.as_str() {
                "adguard-dns-filter" => ("ads", "https://adguard-dns.io/", "拦截广告与跟踪域名"),
                "adblock-dns-filters" => (
                    "regional",
                    "https://github.com/217heidai/adblockfilters",
                    "面向中文网站的广告过滤",
                ),
                "hagezi-tif" => (
                    "security",
                    "https://github.com/hagezi/dns-blocklists",
                    "拦截恶意软件与钓鱼域名",
                ),
                _ => (
                    "family",
                    "https://github.com/hagezi/dns-blocklists",
                    "家庭网络内容分类过滤",
                ),
            };
            FilterPresetItem {
                id: filter.id,
                name: filter.name,
                category: category.into(),
                url: filter.url,
                homepage: homepage.into(),
                description: description.into(),
                recommended: filter.enabled,
            }
        })
        .collect();
    let upstreams = [
        (
            "cloudflare",
            "Cloudflare",
            "doh",
            "https://cloudflare-dns.com/dns-query",
            "1.1.1.1",
            "global",
        ),
        (
            "quad9",
            "Quad9",
            "dot",
            "tls://dns.quad9.net",
            "9.9.9.9",
            "global",
        ),
        (
            "alidns",
            "阿里 DNS",
            "doh",
            "https://dns.alidns.com/dns-query",
            "223.5.5.5",
            "cn",
        ),
    ]
    .into_iter()
    .map(
        |(id, name, protocol, address, ip, region)| UpstreamPresetItem {
            id: id.into(),
            name: name.into(),
            protocol: protocol.into(),
            address: address.into(),
            bootstrap: vec![ip.into()],
            region: region.into(),
            privacy_note: "加密传输，解析服务商可见查询域名".into(),
        },
    )
    .collect();
    PresetCatalog { filters, upstreams }
}
