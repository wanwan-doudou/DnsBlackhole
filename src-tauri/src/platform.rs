#![cfg_attr(
    all(
        feature = "desktop",
        not(feature = "system-service"),
        any(target_os = "linux", target_os = "macos")
    ),
    allow(dead_code)
)]

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

#[derive(Default, Debug, Serialize, Deserialize)]
pub(crate) struct NetworkInterfaceSummary {
    name: String,
    ipv4: Vec<String>,
    ipv6: Vec<String>,
    is_loopback: bool,
    is_active: bool,
}
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PlatformCapabilities {
    background_service: bool,
    system_dns: bool,
    autostart: bool,
    storage_migration: bool,
    updater: bool,
    web_auth: bool,
}
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct PlatformInfo {
    os: String,
    arch: String,
    app_version: String,
    runtime_kind: String,
    lan_ipv4: Vec<String>,
    lan_ipv6: Vec<String>,
    interfaces: Vec<NetworkInterfaceSummary>,
    capabilities: PlatformCapabilities,
}

pub(crate) fn platform_info(web: bool) -> Result<PlatformInfo, String> {
    let mut interfaces: Vec<_> = interface_addresses()?.into_values().collect();
    let (lan_ipv4, lan_ipv6) = lan_addresses(&mut interfaces);
    #[cfg(all(target_os = "linux", feature = "system-service"))]
    let system_dns = crate::privileged_bridge::linux_system_dns::supports_takeover();
    #[cfg(not(all(target_os = "linux", feature = "system-service")))]
    let system_dns = cfg!(any(windows, target_os = "macos"));
    let managed_desktop = !web && cfg!(any(windows, target_os = "macos"));
    Ok(PlatformInfo {
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        app_version: env!("CARGO_PKG_VERSION").into(),
        runtime_kind: if web { "web_admin" } else { "desktop" }.into(),
        lan_ipv4,
        lan_ipv6,
        interfaces,
        capabilities: PlatformCapabilities {
            background_service: managed_desktop,
            system_dns,
            autostart: !web,
            storage_migration: managed_desktop,
            updater: !web,
            web_auth: web,
        },
    })
}

fn lan_addresses(interfaces: &mut [NetworkInterfaceSummary]) -> (Vec<String>, Vec<String>) {
    let mut lan4 = BTreeSet::new();
    let mut lan6 = BTreeSet::new();
    for interface in interfaces {
        interface.ipv4.sort();
        interface.ipv4.dedup();
        interface.ipv6.sort();
        interface.ipv6.dedup();
        if interface.is_active && !interface.is_loopback {
            lan4.extend(
                interface
                    .ipv4
                    .iter()
                    .filter(|ip| ip.parse::<Ipv4Addr>().is_ok_and(|v| !v.is_link_local()))
                    .cloned(),
            );
            lan6.extend(
                interface
                    .ipv6
                    .iter()
                    .filter(|ip| {
                        ip.parse::<Ipv6Addr>()
                            .is_ok_and(|v| !v.is_unicast_link_local())
                    })
                    .cloned(),
            );
        }
    }
    (lan4.into_iter().collect(), lan6.into_iter().collect())
}

pub(crate) fn local_ips() -> Result<BTreeSet<IpAddr>, String> {
    Ok(interface_addresses()?
        .into_values()
        .flat_map(|r| r.ipv4.into_iter().chain(r.ipv6))
        .filter_map(|ip| ip.parse().ok())
        .collect())
}
impl NetworkInterfaceSummary {
    fn add(&mut self, ip: IpAddr) {
        if ip.is_unspecified() || ip.is_multicast() || (ip.is_loopback() && !self.is_loopback) {
            return;
        }
        match ip {
            IpAddr::V4(v) => self.ipv4.push(v.to_string()),
            IpAddr::V6(v) => self.ipv6.push(v.to_string()),
        }
    }
}

#[cfg(unix)]
fn interface_addresses() -> Result<BTreeMap<String, NetworkInterfaceSummary>, String> {
    use std::{ffi::CStr, ptr};
    let mut head = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    struct List(*mut libc::ifaddrs);
    impl Drop for List {
        fn drop(&mut self) {
            unsafe { libc::freeifaddrs(self.0) }
        }
    }
    let list = List(head);
    let mut result = BTreeMap::new();
    let mut cursor = list.0;
    while let Some(interface) = unsafe { cursor.as_ref() } {
        cursor = interface.ifa_next;
        let name = unsafe { CStr::from_ptr(interface.ifa_name) }
            .to_string_lossy()
            .into_owned();
        let flags = interface.ifa_flags as i32;
        let row = result
            .entry(name.clone())
            .or_insert_with(|| NetworkInterfaceSummary {
                name,
                is_loopback: flags & libc::IFF_LOOPBACK != 0,
                is_active: flags & libc::IFF_UP != 0 && flags & libc::IFF_RUNNING != 0,
                ..Default::default()
            });
        let addr = interface.ifa_addr;
        if !addr.is_null() {
            match unsafe { (*addr).sa_family } as i32 {
                libc::AF_INET => row.add(
                    Ipv4Addr::from(
                        unsafe { (*addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr }
                            .to_ne_bytes(),
                    )
                    .into(),
                ),
                libc::AF_INET6 => row.add(
                    Ipv6Addr::from(unsafe {
                        (*addr.cast::<libc::sockaddr_in6>()).sin6_addr.s6_addr
                    })
                    .into(),
                ),
                _ => (),
            }
        }
    }
    Ok(result)
}

#[cfg(windows)]
fn interface_addresses() -> Result<BTreeMap<String, NetworkInterfaceSummary>, String> {
    use std::{
        mem::{MaybeUninit, size_of},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA},
        NetworkManagement::{IpHelper::*, Ndis::IfOperStatusUp},
        Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6},
    };
    let mut bytes = 16384u32;
    let flags = GAA_FLAG_SKIP_ANYCAST
        | GAA_FLAG_SKIP_MULTICAST
        | GAA_FLAG_SKIP_DNS_SERVER
        | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    loop {
        let mut buffer = vec![
            MaybeUninit::<IP_ADAPTER_ADDRESSES_LH>::uninit();
            (bytes as usize).div_ceil(size_of::<IP_ADAPTER_ADDRESSES_LH>())
        ];
        let mut cursor = buffer.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        let code = unsafe {
            GetAdaptersAddresses(AF_UNSPEC.into(), flags, ptr::null(), cursor, &mut bytes)
        };
        if code == ERROR_BUFFER_OVERFLOW {
            continue;
        }
        if code == ERROR_NO_DATA {
            return Ok(BTreeMap::new());
        }
        if code != 0 {
            return Err(std::io::Error::from_raw_os_error(code as i32).to_string());
        }
        let mut result = BTreeMap::new();
        while let Some(adapter) = unsafe { cursor.as_ref() } {
            cursor = adapter.Next;
            let mut len = 0;
            if !adapter.FriendlyName.is_null() {
                while unsafe { *adapter.FriendlyName.add(len) } != 0 {
                    len += 1;
                }
            }
            let name = if len == 0 {
                adapter.Ipv6IfIndex.to_string()
            } else {
                String::from_utf16_lossy(unsafe {
                    std::slice::from_raw_parts(adapter.FriendlyName, len)
                })
            };
            let mut interface = NetworkInterfaceSummary {
                name: name.clone(),
                is_loopback: adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK,
                is_active: adapter.OperStatus == IfOperStatusUp,
                ..Default::default()
            };
            let mut unicast = adapter.FirstUnicastAddress;
            while let Some(addr) = unsafe { unicast.as_ref() } {
                unicast = addr.Next;
                let socket = addr.Address.lpSockaddr;
                if let Some(sa) = unsafe { socket.as_ref() } {
                    match sa.sa_family {
                        AF_INET => interface.add(
                            Ipv4Addr::from(
                                unsafe { (*socket.cast::<SOCKADDR_IN>()).sin_addr.S_un.S_addr }
                                    .to_ne_bytes(),
                            )
                            .into(),
                        ),
                        AF_INET6 => interface.add(
                            Ipv6Addr::from(unsafe {
                                (*socket.cast::<SOCKADDR_IN6>()).sin6_addr.u.Byte
                            })
                            .into(),
                        ),
                        _ => (),
                    }
                }
            }
            result.insert(name, interface);
        }
        return Ok(result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_local_addresses_remain_visible_only_in_interface_details() {
        let mut interfaces = [NetworkInterfaceSummary {
            is_active: true,
            ..Default::default()
        }];
        for ip in [
            "169.254.8.1",
            "192.168.1.2",
            "fe80::1",
            "febf::2",
            "fd00::2",
        ] {
            interfaces[0].add(ip.parse().unwrap());
        }
        let (v4, v6) = lan_addresses(&mut interfaces);
        assert_eq!(v4, ["192.168.1.2"]);
        assert_eq!(v6, ["fd00::2"]);
        assert_eq!(interfaces[0].ipv4, ["169.254.8.1", "192.168.1.2"]);
        assert_eq!(interfaces[0].ipv6, ["fd00::2", "fe80::1", "febf::2"]);
    }

    #[test]
    fn platform_reports_only_active_non_loopback_lan_addresses_and_runtime_capabilities() {
        let desktop = platform_info(false).unwrap();
        assert_eq!(desktop.os, std::env::consts::OS);
        assert_eq!(desktop.arch, std::env::consts::ARCH);
        assert_eq!(desktop.app_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(desktop.runtime_kind, "desktop");
        let mut expected = BTreeSet::new();
        for interface in desktop.interfaces {
            assert!(!interface.name.is_empty());
            if interface.is_active && !interface.is_loopback {
                expected.extend(
                    interface
                        .ipv4
                        .into_iter()
                        .chain(interface.ipv6)
                        .filter(|ip| match ip.parse().unwrap() {
                            IpAddr::V4(v) => !v.is_link_local(),
                            IpAddr::V6(v) => !v.is_unicast_link_local(),
                        }),
                );
            }
        }
        let addresses: BTreeSet<_> = desktop
            .lan_ipv4
            .into_iter()
            .chain(desktop.lan_ipv6)
            .collect();
        assert_eq!(addresses, expected);
        assert!(
            addresses
                .iter()
                .all(|ip| !ip.parse::<IpAddr>().unwrap().is_loopback())
        );
        let web = platform_info(true).unwrap();
        assert_eq!(web.runtime_kind, "web_admin");
        assert!(web.capabilities.web_auth);
        assert!(!web.capabilities.updater);
        assert!(!web.capabilities.storage_migration);
        assert!(desktop.capabilities.updater);
    }
}
