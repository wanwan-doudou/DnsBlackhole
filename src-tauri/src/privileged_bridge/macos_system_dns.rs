use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct MacosSystemDnsStatus {
    pub supported: bool,
    pub managed: bool,
    pub in_effect: bool,
    pub conflict: bool,
    pub recovery_pending: bool,
    pub message: String,
    pub services: Vec<String>,
    pub active_services: Vec<ServiceStatus>,
    pub backup_services: Vec<BackupService>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ServiceStatus {
    service_id: String,
    name: String,
    device: Option<String>,
    servers: Option<Vec<String>>,
    backed_up: bool,
    in_effect: bool,
    uses_local_dns: bool,
    conflict: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct BackupService {
    service_id: String,
    name: String,
    servers: Option<Vec<String>>,
}

#[cfg(any(target_os = "macos", test))]
mod transaction {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    pub(super) type Servers = Option<Vec<String>>;
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub(super) struct Service {
        pub name: String,
        pub device: String,
        pub active: bool,
    }

    pub(super) fn enabled_services(output: &str) -> BTreeSet<&str> {
        output
            .lines()
            .map(str::trim)
            .filter(|name| {
                !name.is_empty() && !name.starts_with('*') && !name.starts_with("An asterisk")
            })
            .collect()
    }

    pub(super) fn physical_services(order: &str, enabled: &BTreeSet<&str>) -> Vec<Service> {
        let mut name: Option<&str> = None;
        let mut result = Vec::new();
        for line in order.lines().map(str::trim) {
            if let Some(detail) = line.strip_prefix("(Hardware Port: ") {
                let Some((port, device)) = detail.trim_end_matches(')').rsplit_once(", Device: ")
                else {
                    continue;
                };
                let Some(name) = name.take() else { continue };
                let virtual_port = |s: &str| {
                    [
                        "vpn",
                        "utun",
                        "bridge",
                        "bluetooth",
                        "tunnel",
                        "virtual",
                        "thunderbolt bridge",
                        "vlan",
                        "bond",
                    ]
                    .iter()
                    .any(|v| s.to_ascii_lowercase().contains(v))
                };
                if enabled.contains(name)
                    && !virtual_port(port)
                    && device
                        .strip_prefix("en")
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    result.push(Service {
                        name: name.to_owned(),
                        device: device.to_owned(),
                        active: false,
                    });
                }
            } else {
                name = line
                    .strip_prefix('(')
                    .and_then(|l| l.split_once(") "))
                    .map(|(_, n)| n);
            }
        }
        result
    }

    pub(super) fn parse_servers(output: &str) -> Result<Servers, String> {
        let text = output.trim();
        if text == "Empty" || text.starts_with("There aren't any DNS Servers set on ") {
            return Ok(None);
        }
        let addresses = text
            .lines()
            .map(|v| {
                v.trim()
                    .parse::<IpAddr>()
                    .map(|a| a.to_string())
                    .map_err(|_| format!("无法识别系统 DNS 地址：{v}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if addresses.is_empty() {
            return Err("系统未返回 DNS 配置".into());
        }
        Ok(Some(addresses))
    }

    fn local() -> Servers {
        Some(vec!["127.0.0.1".into(), "::1".into()])
    }
    fn uses_local(s: &Servers) -> bool {
        s.iter()
            .flatten()
            .any(|v| v.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
    }

    #[derive(Deserialize, Default)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct Fallback {
        pub preset: String,
        #[serde(default, alias = "ipv4_servers")]
        pub ipv4_servers: Vec<String>,
        #[serde(default, alias = "ipv6_servers")]
        pub ipv6_servers: Vec<String>,
    }

    impl Fallback {
        fn target(&self, original: &Servers) -> Result<Servers, String> {
            let values = match self.preset.as_str() {
                "backup" => return Ok(original.clone()),
                "automatic" | "dhcp" => return Ok(None),
                "google" => &[
                    "8.8.8.8",
                    "8.8.4.4",
                    "2001:4860:4860::8888",
                    "2001:4860:4860::8844",
                ][..],
                "cloudflare" => &[
                    "1.1.1.1",
                    "1.0.0.1",
                    "2606:4700:4700::1111",
                    "2606:4700:4700::1001",
                ],
                "quad9" => &["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
                "dns114" => &["114.114.114.114", "114.114.115.115"],
                "custom" => {
                    let mut values = Vec::new();
                    for value in &self.ipv4_servers {
                        let ip: Ipv4Addr = value
                            .trim()
                            .parse()
                            .map_err(|_| format!("无效的 IPv4 DNS：{value}"))?;
                        values.push(IpAddr::V4(ip));
                    }
                    for value in &self.ipv6_servers {
                        let ip: Ipv6Addr = value
                            .trim()
                            .parse()
                            .map_err(|_| format!("无效的 IPv6 DNS：{value}"))?;
                        values.push(IpAddr::V6(ip));
                    }
                    if values.is_empty()
                        || values
                            .iter()
                            .any(|a| a.is_loopback() || a.is_unspecified() || a.is_multicast())
                    {
                        return Err("请输入可用于恢复网络的单播 DNS 地址".into());
                    }
                    return Ok(Some(values.into_iter().map(|ip| ip.to_string()).collect()));
                }
                _ => return Err("不支持的 DNS 恢复预设".into()),
            };
            Ok(Some(values.iter().map(|s| s.to_string()).collect()))
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    pub(super) struct Original {
        device: String,
        servers: Servers,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recovery_from: Servers,
    }
    pub(super) type Backup = BTreeMap<String, Original>;

    fn current_service<'a>(
        services: &'a [Service],
        saved_name: &str,
        device: &str,
    ) -> Result<Option<&'a Service>, String> {
        let mut matches = services.iter().filter(|s| s.device == device);
        if let Some(exact) = matches.clone().find(|s| s.name == saved_name) {
            return Ok(Some(exact));
        }
        let service = matches.next();
        if matches.next().is_some() {
            return Err(format!(
                "{saved_name} 已更名，设备 {device} 对应多个网络服务，已保留备份"
            ));
        }
        Ok(service)
    }

    // 磁盘备份沿用原显示名作键。每次操作按设备重新关联，再用当前名称调用 networksetup。
    fn backup_by_current_name(services: &[Service], backup: &Backup) -> Result<Backup, String> {
        let mut resolved = Backup::new();
        for (saved_name, original) in backup {
            let name = current_service(services, saved_name, &original.device)?
                .map_or(saved_name, |s| &s.name);
            if resolved.insert(name.clone(), original.clone()).is_some() {
                return Err(format!("多条原始备份对应网络服务 {name}，已保留备份"));
            }
        }
        Ok(resolved)
    }

    pub(super) trait Network {
        fn list(&self) -> Result<Vec<Service>, String>;
        fn get(&self, name: &str) -> Result<Servers, String>;
        fn set(&self, name: &str, servers: &Servers) -> Result<(), String>;
        fn persist(&self, backup: &Backup) -> Result<(), String>;
    }

    pub(super) fn status(
        net: &impl Network,
        backup: &Backup,
    ) -> Result<MacosSystemDnsStatus, String> {
        let services = net.list()?;
        let backup = backup_by_current_name(&services, backup)?;
        let mut result = MacosSystemDnsStatus {
            supported: true,
            managed: !backup.is_empty(),
            ..Default::default()
        };
        for (name, original) in &backup {
            result.services.push(name.clone());
            result.backup_services.push(BackupService {
                service_id: original.device.clone(),
                name: name.clone(),
                servers: original.servers.clone(),
            });
        }
        for service in services {
            if !service.active && !backup.contains_key(&service.name) {
                continue;
            }
            let servers = net.get(&service.name)?;
            let original = backup.get(&service.name);
            let effective = servers == local();
            let conflict = original.is_some_and(|b| b.device != service.device || !effective);
            result.conflict |= conflict;
            if !service.active {
                continue;
            }
            result.active_services.push(ServiceStatus {
                service_id: service.device.clone(),
                name: service.name,
                device: Some(service.device),
                uses_local_dns: uses_local(&servers),
                servers,
                backed_up: original.is_some(),
                in_effect: effective,
                conflict,
            });
        }
        result.in_effect = result.managed
            && !result.active_services.is_empty()
            && result
                .active_services
                .iter()
                .all(|s| s.backed_up && s.in_effect && !s.conflict);
        result.recovery_pending = result.managed
            && (result.conflict
                || result
                    .services
                    .iter()
                    .any(|name| !result.active_services.iter().any(|s| &s.name == name)));
        result.message = if result.conflict {
            "外部 DNS 配置已变更，保留原始备份"
        } else if result.in_effect {
            "系统 DNS 已接管"
        } else if result.managed {
            "存在待恢复的网络服务"
        } else {
            "系统 DNS 未接管"
        }
        .into();
        Ok(result)
    }

    pub(super) fn takeover(net: &impl Network, backup: &mut Backup) -> Result<(), String> {
        let mut pending = Vec::new();
        let services = net.list()?;
        *backup = backup_by_current_name(&services, backup)?;
        for service in services.into_iter().filter(|s| s.active) {
            let before = net.get(&service.name)?;
            if let Some(original) = backup.get(&service.name) {
                if original.device != service.device || before != local() {
                    return Err(format!("{} 的 DNS 配置已变更", service.name));
                }
            } else {
                if uses_local(&before) {
                    return Err(format!("{} 已使用本机 DNS，请先选择恢复预设", service.name));
                }
                pending.push((service, before));
            }
        }
        if pending.is_empty() {
            return if backup.is_empty() {
                Err("没有活动的物理网络服务".into())
            } else {
                Ok(())
            };
        }
        for (s, before) in &pending {
            backup.insert(
                s.name.clone(),
                Original {
                    device: s.device.clone(),
                    servers: before.clone(),
                    recovery_from: None,
                },
            );
        }
        net.persist(backup)?;
        for (index, (s, before)) in pending.iter().enumerate() {
            let mut attempted = index;
            let apply = net.get(&s.name).and_then(|current| {
                if &current != before {
                    return Err(format!("{} 的 DNS 在接管前已变更", s.name));
                }
                attempted += 1;
                set_verified(net, &s.name, &local())
            });
            if let Err(error) = apply {
                // 预检冲突的服务和后续服务尚未写入，不能把外部修改当成本事务回滚。
                for (untouched, _) in &pending[attempted..] {
                    backup.remove(&untouched.name);
                }
                let names = pending[..attempted]
                    .iter()
                    .rev()
                    .map(|(s, _)| s.name.clone())
                    .collect();
                return match rollback_takeover(net, backup, names) {
                    Ok(()) => Err(error),
                    Err(recovery) => Err(format!("{error}；回滚未完成：{recovery}")),
                };
            }
        }
        Ok(())
    }

    fn set_verified(net: &impl Network, name: &str, target: &Servers) -> Result<(), String> {
        net.set(name, target)?;
        if &net.get(name)? != target {
            return Err(format!("{name} 的 DNS 写入后校验失败"));
        }
        Ok(())
    }

    fn rollback_takeover(
        net: &impl Network,
        backup: &mut Backup,
        names: Vec<String>,
    ) -> Result<(), String> {
        let services = net.list()?;
        let mut errors = Vec::new();
        for name in names {
            let original = &backup[&name];
            let target = original.servers.clone();
            let action = (|| {
                let service = current_service(&services, &name, &original.device)?
                    .ok_or_else(|| format!("{name} 的原始接口不可用"))?;
                let current = net.get(&service.name)?;
                if current == target {
                    return Ok(());
                }
                if current != local() {
                    return Err(format!("{name} 存在外部 DNS 配置，已保留备份"));
                }
                set_verified(net, &service.name, &target)
            })();
            match action {
                Ok(()) => {
                    backup.remove(&name);
                }
                Err(error) => errors.push(error),
            }
        }
        net.persist(backup)?;
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("；"))
        }
    }

    struct RestoreChange {
        name: String,
        before: Servers,
        target: Servers,
    }

    fn apply_restore(net: &impl Network, changes: &[RestoreChange]) -> Result<(), String> {
        for (index, change) in changes.iter().enumerate() {
            let mut attempted = index;
            let apply = net.get(&change.name).and_then(|current| {
                if current != change.before {
                    return Err(format!("{} 的 DNS 在恢复前已变更", change.name));
                }
                attempted += 1;
                set_verified(net, &change.name, &change.target)
            });
            if let Err(mut error) = apply {
                // 系统命令可能在部分生效后报错。逐项读回，只撤销本事务写入的值。
                for previous in changes[..attempted].iter().rev() {
                    let rollback = net.get(&previous.name).and_then(|current| {
                        if current == previous.before {
                            Ok(())
                        } else if current == previous.target {
                            set_verified(net, &previous.name, &previous.before)
                        } else {
                            Err(format!("{} 的外部 DNS 已保留", previous.name))
                        }
                    });
                    if let Err(reason) = rollback {
                        error.push_str(&format!("；回滚未完成：{reason}"));
                    }
                }
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn restore(
        net: &impl Network,
        backup: &mut Backup,
        fallback: Option<&Fallback>,
    ) -> Result<(), String> {
        let fallback = fallback.filter(|f| f.preset != "backup");
        let replacement = fallback.map(|f| f.target(&None)).transpose()?;
        if backup.is_empty() && replacement.is_none() {
            return Ok(());
        }
        let services = net.list()?;
        let mut changes = Vec::new();
        if backup.is_empty() {
            let target = replacement.as_ref().expect("已校验恢复预设");
            let mut recovery = Backup::new();
            for service in services.iter().filter(|s| s.active) {
                let before = net.get(&service.name)?;
                if before.as_ref().is_some_and(|v| {
                    !v.is_empty() && v.iter().all(|s| matches!(s.as_str(), "127.0.0.1" | "::1"))
                }) {
                    // 原始备份缺失时，用户选定的外部地址是中断后可继续使用的恢复目标。
                    recovery.insert(
                        service.name.clone(),
                        Original {
                            device: service.device.clone(),
                            servers: target.clone(),
                            recovery_from: before.clone(),
                        },
                    );
                    changes.push(RestoreChange {
                        name: service.name.clone(),
                        before,
                        target: target.clone(),
                    });
                }
            }
            if changes.is_empty() {
                return Err("没有仅使用本机 DNS 的活动物理网络服务".into());
            }
            net.persist(&recovery)?;
            *backup = recovery;
        } else {
            for (name, original) in backup_by_current_name(&services, backup)? {
                if !services
                    .iter()
                    .any(|s| s.name == name && s.device == original.device)
                {
                    return Err(format!("{name} 的原始接口不可用，已保留备份"));
                }
                let before = net.get(&name)?;
                let target = replacement.as_ref().unwrap_or(&original.servers);
                if &before == target {
                    continue;
                }
                if before != local()
                    && (original.recovery_from.is_none() || before != original.recovery_from)
                {
                    return Err(format!("{name} 存在外部 DNS 配置，已保留备份"));
                }
                changes.push(RestoreChange {
                    name,
                    before,
                    target: target.clone(),
                });
            }
        }
        apply_restore(net, &changes)?;
        net.persist(&Backup::new())?;
        backup.clear();
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::cell::RefCell;
        #[test]
        fn parses_enabled_physical_interfaces_and_dhcp() {
            let names = enabled_services(
                "An asterisk (*) denotes disabled.\nWi-Fi\n*Disabled\nUSB LAN\nBluetooth PAN\nBridge",
            );
            let order = "(1) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n(2) USB LAN\n(Hardware Port: USB Ethernet, Device: en2)\n(3) Bluetooth PAN\n(Hardware Port: Bluetooth PAN, Device: en3)\n(4) Bridge\n(Hardware Port: Bridge, Device: bridge0)";
            assert_eq!(
                physical_services(order, &names)
                    .iter()
                    .map(|s| s.device.as_str())
                    .collect::<Vec<_>>(),
                ["en0", "en2"]
            );
            assert_eq!(
                parse_servers("There aren't any DNS Servers set on Wi-Fi.").unwrap(),
                None
            );
            assert_eq!(parse_servers("127.0.0.1\n::1\n").unwrap(), local());
            assert!(parse_servers("unknown response").is_err());
        }
        struct Fake {
            services: Vec<Service>,
            values: RefCell<BTreeMap<String, Servers>>,
            saved: RefCell<Backup>,
            fail_rollback: bool,
        }
        impl Default for Fake {
            fn default() -> Self {
                Self {
                    services: ["a", "b"]
                        .map(|s| Service {
                            name: s.into(),
                            device: s.into(),
                            active: true,
                        })
                        .to_vec(),
                    values: Default::default(),
                    saved: Default::default(),
                    fail_rollback: false,
                }
            }
        }
        impl Network for Fake {
            fn list(&self) -> Result<Vec<Service>, String> {
                Ok(self.services.clone())
            }
            fn get(&self, n: &str) -> Result<Servers, String> {
                if !self.services.iter().any(|s| s.name == n) {
                    return Err(format!("服务 {n} 不存在"));
                }
                Ok(self.values.borrow().get(n).cloned().unwrap_or_default())
            }
            fn set(&self, n: &str, s: &Servers) -> Result<(), String> {
                if self.fail_rollback && ((n == "a" && s.is_none()) || n == "b") {
                    return Err("写入失败".into());
                }
                self.values.borrow_mut().insert(n.into(), s.clone());
                Ok(())
            }
            fn persist(&self, b: &Backup) -> Result<(), String> {
                *self.saved.borrow_mut() = b.clone();
                Ok(())
            }
        }
        #[test]
        fn rollback_keeps_failed_original_and_restore_respects_external_changes() {
            let mut b = Backup::new();
            let mut net = Fake {
                fail_rollback: true,
                ..Default::default()
            };
            assert!(takeover(&net, &mut b).is_err());
            assert!(net.saved.borrow().contains_key("a"));
            assert!(!b.contains_key("b"));
            net.fail_rollback = false;
            let external = Some(vec!["9.9.9.9".into()]);
            net.set("a", &external).unwrap();
            assert!(status(&net, &b).unwrap().conflict);
            assert!(restore(&net, &mut b, None).is_err());
            assert_eq!(net.get("a").unwrap(), external);
            assert!(b.contains_key("a"));
            net.set("a", &local()).unwrap();
            restore(&net, &mut b, None).unwrap();
            assert!(b.is_empty());
        }
        #[test]
        fn restore_preflights_every_interface_and_retains_journal_on_write_failure() {
            let mut net = Fake::default();
            let mut backup = Backup::new();
            takeover(&net, &mut backup).unwrap();
            let external = Some(vec!["192.168.1.2".into(), "::1".into()]);
            net.set("b", &external).unwrap();
            assert!(restore(&net, &mut backup, None).is_err());
            assert_eq!(net.get("a").unwrap(), local());
            assert_eq!(net.get("b").unwrap(), external);
            net.set("b", &local()).unwrap();
            let fallback = Fallback {
                preset: "quad9".into(),
                ..Default::default()
            };
            net.fail_rollback = true;
            assert!(restore(&net, &mut backup, Some(&fallback)).is_err());
            assert_eq!(net.get("a").unwrap(), local());
            assert_eq!(net.saved.borrow().len(), 2);
            assert!(net.saved.borrow().values().all(|b| b.servers.is_none()));
            net.fail_rollback = false;
            restore(&net, &mut backup, Some(&fallback)).unwrap();
            assert!(net.saved.borrow().is_empty());
        }

        #[test]
        fn externally_applied_fallback_before_write_is_never_rolled_back() {
            let net = Fake::default();
            let external = Some(vec!["192.168.1.9".into()]);
            net.set("b", &external).unwrap();
            let change = RestoreChange {
                name: "b".into(),
                before: local(),
                target: external.clone(),
            };
            assert!(apply_restore(&net, &[change]).is_err());
            assert_eq!(net.get("b").unwrap(), external);
        }

        #[test]
        fn missing_backup_fallback_journals_targets_and_preserves_mixed_external_dns() {
            let net = Fake::default();
            let mixed = Some(vec!["127.0.0.1".into(), "192.168.1.1".into()]);
            net.set("a", &Some(vec!["127.0.0.1".into()])).unwrap();
            net.set("b", &mixed).unwrap();
            let mut backup = Backup::new();
            let fallback = Fallback {
                preset: "dhcp".into(),
                ..Default::default()
            };
            restore(&net, &mut backup, Some(&fallback)).unwrap();
            assert_eq!(net.get("a").unwrap(), None);
            assert_eq!(net.get("b").unwrap(), mixed);
            assert!(net.saved.borrow().is_empty());
        }

        fn renamed_wifi() -> (Fake, Backup) {
            let mut net = Fake {
                services: vec![Service {
                    name: "Wi-Fi".into(),
                    device: "en0".into(),
                    active: true,
                }],
                ..Default::default()
            };
            net.set("Wi-Fi", &Some(vec!["192.168.1.1".into()])).unwrap();
            let mut backup = Backup::new();
            takeover(&net, &mut backup).unwrap();
            let old_format = r#"{"Wi-Fi":{"device":"en0","servers":["192.168.1.1"]}}"#;
            assert_eq!(
                serde_json::to_value(&*net.saved.borrow()).unwrap(),
                serde_json::from_str::<serde_json::Value>(old_format).unwrap()
            );
            net.services[0].name = "Office Wi-Fi".into();
            let managed = net.values.get_mut().remove("Wi-Fi").unwrap();
            net.values.get_mut().insert("Office Wi-Fi".into(), managed);
            (net, serde_json::from_str(old_format).unwrap())
        }

        #[test]
        fn renamed_service_uses_current_name_for_status_and_restore() {
            let (net, mut backup) = renamed_wifi();
            let current = status(&net, &backup).unwrap();
            assert!(current.in_effect);
            assert!(!current.conflict && !current.recovery_pending);
            assert_eq!(current.services, ["Office Wi-Fi"]);
            assert_eq!(current.active_services[0].service_id, "en0");
            assert_eq!(current.backup_services[0].service_id, "en0");
            assert_eq!(current.backup_services[0].name, "Office Wi-Fi");
            let mut reloaded = backup.clone();
            takeover(&net, &mut reloaded).unwrap();
            assert_eq!(reloaded.len(), 1);
            restore(&net, &mut backup, None).unwrap();
            assert_eq!(
                net.get("Office Wi-Fi").unwrap(),
                Some(vec!["192.168.1.1".into()])
            );
            assert!(net.saved.borrow().is_empty() && backup.is_empty());
        }

        #[test]
        fn renamed_service_preserves_external_dns_and_backup() {
            let (net, mut backup) = renamed_wifi();
            let external = Some(vec!["127.0.0.1".into(), "::1".into(), "9.9.9.9".into()]);
            net.set("Office Wi-Fi", &external).unwrap();
            let current = status(&net, &backup).unwrap();
            assert!(current.conflict && current.recovery_pending);
            assert!(!current.in_effect);
            assert!(
                restore(&net, &mut backup, None)
                    .unwrap_err()
                    .contains("外部 DNS")
            );
            assert!(takeover(&net, &mut backup).is_err());
            assert_eq!(net.get("Office Wi-Fi").unwrap(), external);
            assert!(net.saved.borrow().contains_key("Wi-Fi"));
        }

        #[test]
        fn renamed_service_never_restores_dns_on_another_device_with_the_old_name() {
            let (mut net, mut backup) = renamed_wifi();
            net.services.push(Service {
                name: "Wi-Fi".into(),
                device: "en2".into(),
                active: true,
            });
            let external = Some(vec!["9.9.9.9".into()]);
            net.set("Wi-Fi", &external).unwrap();
            restore(&net, &mut backup, None).unwrap();
            assert_eq!(net.get("Wi-Fi").unwrap(), external);
            assert_eq!(
                net.get("Office Wi-Fi").unwrap(),
                Some(vec!["192.168.1.1".into()])
            );
            assert!(net.saved.borrow().is_empty());
        }

        #[test]
        fn parses_recovery_presets_and_validates_address_families() {
            for p in [
                "backup",
                "dhcp",
                "automatic",
                "google",
                "cloudflare",
                "quad9",
                "dns114",
                "custom",
            ] {
                let f = Fallback {
                    preset: p.into(),
                    ipv4_servers: vec!["192.168.1.1".into()],
                    ..Default::default()
                };
                assert!(f.target(&None).is_ok(), "{p}");
            }
            assert!(
                Fallback {
                    preset: "custom".into(),
                    ipv6_servers: vec!["8.8.8.8".into()],
                    ..Default::default()
                }
                .target(&None)
                .is_err()
            );
        }
    }
}

#[cfg(target_os = "macos")]
mod native {
    use super::{
        MacosSystemDnsStatus,
        transaction::{
            Backup, Fallback, Network, Servers, Service, enabled_services, parse_servers,
            physical_services, restore, status, takeover,
        },
    };
    use std::{
        fs,
        io::{ErrorKind, Write},
        os::unix::fs::OpenOptionsExt,
        path::{Path, PathBuf},
        process::Command,
    };
    const BACKUP: &str = "macos-system-dns-backup.json";
    struct System(PathBuf);
    fn run(program: &str, args: &[&str]) -> Result<String, String> {
        let result = Command::new(program)
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .map_err(|e| format!("启动 {program} 失败：{e}"))?;
        let output = String::from_utf8(result.stdout).map_err(|e| e.to_string())?;
        if !result.status.success() || output.lines().any(|s| s.starts_with("** Error:")) {
            return Err(format!(
                "{program} 执行失败：{output} {}",
                String::from_utf8_lossy(&result.stderr)
            ));
        }
        Ok(output)
    }
    fn setup(args: &[&str]) -> Result<String, String> {
        run("/usr/sbin/networksetup", args)
    }
    impl System {
        fn load(&self) -> Result<Backup, String> {
            match fs::read(self.0.join(BACKUP)) {
                Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("DNS 原始备份不可读：{e}")),
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(Backup::new()),
                Err(e) => Err(e.to_string()),
            }
        }
    }
    impl Network for System {
        fn list(&self) -> Result<Vec<Service>, String> {
            let list = setup(&["-listallnetworkservices"])?;
            let mut services = physical_services(
                &setup(&["-listnetworkserviceorder"])?,
                &enabled_services(&list),
            );
            let links = run("/sbin/ifconfig", &["-a"])?;
            let mut device = "";
            let mut active = std::collections::BTreeSet::new();
            for line in links.lines() {
                if !line.starts_with(char::is_whitespace) {
                    device = line.split(':').next().unwrap_or("");
                } else if line.trim() == "status: active" {
                    active.insert(device);
                }
            }
            for service in &mut services {
                service.active = active.contains(service.device.as_str());
            }
            Ok(services)
        }
        fn get(&self, name: &str) -> Result<Servers, String> {
            parse_servers(&setup(&["-getdnsservers", name])?)
        }
        fn set(&self, name: &str, servers: &Servers) -> Result<(), String> {
            let mut args = vec!["-setdnsservers", name];
            if let Some(v) = servers {
                args.extend(v.iter().map(String::as_str));
            } else {
                args.push("Empty");
            }
            setup(&args).map(|_| ())
        }
        fn persist(&self, b: &Backup) -> Result<(), String> {
            let path = self.0.join(BACKUP);
            let save = || -> std::io::Result<()> {
                if b.is_empty() {
                    match fs::remove_file(&path) {
                        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
                        r => r?,
                    }
                } else {
                    let tmp = path.with_extension("tmp");
                    // 目录仅守护进程可写；清理上次断电遗留的临时文件，创建时即限制权限。
                    match fs::remove_file(&tmp) {
                        Err(e) if e.kind() == ErrorKind::NotFound => (),
                        r => r?,
                    }
                    let mut file = fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(&tmp)?;
                    file.write_all(&serde_json::to_vec(b)?)?;
                    file.sync_all()?;
                    fs::rename(tmp, &path)?;
                }
                fs::File::open(&self.0)?.sync_all()
            };
            save().map_err(|e| format!("保存系统 DNS 恢复记录失败：{e}"))
        }
    }

    #[cfg(feature = "desktop")]
    pub(crate) fn backup_exists(dir: &Path) -> Result<bool, String> {
        dir.join(BACKUP)
            .try_exists()
            .map_err(|e| format!("无法检查系统 DNS 备份：{e}"))
    }

    pub(crate) fn restore_for_uninstall(dir: &Path) -> Result<(), String> {
        let system = System(dir.into());
        restore(&system, &mut system.load()?, None)
    }

    pub(crate) fn validate_managed_config(
        dir: &Path,
        config: &crate::config::AppConfig,
    ) -> Result<(), String> {
        if !System(dir.into()).load()?.is_empty() {
            if !config.enabled {
                return Err("请先恢复 macOS 系统 DNS 再停止服务".into());
            }
            crate::privileged_bridge::validate_system_dns_config(config)?;
        }
        Ok(())
    }

    pub(crate) fn operate(
        dir: &Path,
        method: &str,
        params: Option<&Fallback>,
    ) -> Result<MacosSystemDnsStatus, String> {
        let net = System(dir.into());
        let mut backup = net.load()?;
        match method {
            "take_over_macos_system_dns" => takeover(&net, &mut backup)?,
            "restore_macos_system_dns" | "restore_macos_system_dns_with_fallback" => {
                restore(&net, &mut backup, params)?
            }
            "get_macos_system_dns_status" => (),
            _ => return Err("未知 macOS 系统 DNS 操作".into()),
        }
        status(&net, &backup)
    }
}
#[cfg(all(feature = "desktop", target_os = "macos"))]
pub(crate) use native::backup_exists;
#[cfg(target_os = "macos")]
pub(crate) use native::{operate, restore_for_uninstall, validate_managed_config};
