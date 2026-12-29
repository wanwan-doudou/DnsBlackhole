use super::*;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct ProtectionHealth {
    pub observed_at: u64,
    pub service_installed: bool,
    pub service_running: bool,
    pub service_ready: bool,
    pub service_needs_repair: bool,
    pub service_requires_approval: bool,
    pub service_version: Option<String>,
    pub expected_version: String,
    pub dns_running: bool,
    pub protection_paused: bool,
    pub protection_paused_until: Option<u64>,
    pub filters_enabled: bool,
    pub active_block_rules: usize,
    pub active_allow_rules: usize,
    pub listen_addr: String,
    pub system_dns_supported: bool,
    pub system_dns_managed: bool,
    pub system_dns_in_effect: bool,
    pub system_dns_conflict: bool,
    #[serde(default)]
    pub system_dns_observed: bool,
    #[serde(default)]
    pub system_dns_pending: bool,
    pub last_error: Option<String>,
}
impl ProtectionHealth {
    pub(crate) fn observed() -> Self {
        Self {
            observed_at: unix_now(),
            expected_version: env!("CARGO_PKG_VERSION").into(),
            system_dns_supported: true,
            ..Default::default()
        }
    }
}
pub(crate) fn protection_health(state: &AppState) -> Result<ProtectionHealth, String> {
    let mut h = ProtectionHealth::observed();
    {
        let _runtime = state
            .runtime_update_lock
            .lock()
            .map_err(|_| "DNS 运行状态锁已损坏")?;
        let config = state.current_config()?;
        h.dns_running = state
            .server
            .lock()
            .map_err(|_| "DNS 服务状态不可读")?
            .as_ref()
            .is_some_and(|s| !s.has_finished_threads());
        let rules = state
            .effective_summary
            .lock()
            .map_err(|_| "过滤规则状态不可读")?;
        h.filters_enabled = config.use_filters;
        if h.dns_running {
            h.active_block_rules = rules.block_rules;
            h.active_allow_rules = rules.allow_rules;
        }
        h.listen_addr = config
            .listen_socket_addrs()?
            .into_iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(" / ");
        h.protection_paused_until =
            active_pause_deadline(&state.protection_paused_until, h.observed_at);
        h.protection_paused = h.protection_paused_until.is_some();
        h.last_error = state
            .last_error
            .lock()
            .map_err(|_| "服务错误状态不可读")?
            .clone();
        if h.last_error.is_none() {
            h.last_error = state
                .stats
                .lock()
                .map_err(|_| "DNS 统计状态不可读")?
                .last_error
                .clone();
        }
    }
    h.service_installed = true;
    h.service_running = true;
    h.service_ready = true;
    h.service_version = Some(h.expected_version.clone());
    #[cfg(windows)]
    let system =
        crate::privileged_bridge::windows_system_dns::system_dns_status(&state.default_data_dir)
            .map(|s| {
                (
                    true,
                    s.managed,
                    s.in_effect,
                    s.active_adapters.iter().any(|a| {
                        (a.backed_up && !a.in_effect) || (!a.backed_up && a.uses_local_dns)
                    }),
                    s.managed && !s.in_effect,
                )
            });
    #[cfg(target_os = "macos")]
    let system = {
        let _runtime = state
            .runtime_update_lock
            .lock()
            .map_err(|_| "系统 DNS 操作锁已损坏")?;
        crate::privileged_bridge::macos_system_dns::operate(
            &state.default_data_dir,
            "get_macos_system_dns_status",
            None,
        )
        .map(|s| {
            (
                s.supported,
                s.managed,
                s.in_effect,
                s.conflict,
                s.recovery_pending || (s.managed && !s.in_effect),
            )
        })
    };
    #[cfg(all(target_os = "linux", feature = "system-service"))]
    let system = crate::privileged_bridge::linux_system_dns::system_dns_status(
        &state.default_data_dir,
    )
    .map(|s| {
        (
            s.supported,
            s.desired,
            s.effective,
            s.conflict,
            s.pending || (s.desired && !s.effective),
        )
    });
    #[cfg(all(target_os = "linux", not(feature = "system-service")))]
    let system: Result<_, String> = Ok((false, false, false, false, false));
    match system {
        Ok((supported, managed, effect, conflict, pending)) => {
            h.system_dns_observed = true;
            h.system_dns_supported = supported;
            h.system_dns_managed = managed;
            h.system_dns_in_effect = effect;
            h.system_dns_conflict = conflict;
            h.system_dns_pending = pending;
        }
        Err(error) => {
            h.system_dns_observed = false;
            h.last_error = Some(error);
        }
    }
    Ok(h)
}
