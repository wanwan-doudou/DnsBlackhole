#[cfg(not(debug_assertions))]
use tauri_plugin_autostart::ManagerExt;
pub(super) fn detect_system_proxy() -> Result<Option<String>, String> {
    #[cfg(windows)]
    {
        use winreg::{RegKey, enums::HKEY_CURRENT_USER};

        let internet_settings = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
            .map_err(|error| format!("读取当前用户系统代理失败：{error}"))?;
        let enabled = internet_settings
            .get_value::<u32, _>("ProxyEnable")
            .unwrap_or_default()
            != 0;
        if !enabled {
            return Ok(None);
        }
        let setting = internet_settings
            .get_value::<String, _>("ProxyServer")
            .unwrap_or_default();
        Ok(proxy_url_from_setting(&setting))
    }

    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("/usr/sbin/scutil")
            .arg("--proxy")
            .output()
            .map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).into_owned());
        }
        Ok(parse_scutil_proxy(&String::from_utf8_lossy(&output.stdout)))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
            if let Some(value) = std::env::var_os(name)
                && let Some(proxy) = proxy_url_from_setting(&value.to_string_lossy())
            {
                return Ok(Some(proxy));
            }
        }
        Ok(None)
    }
}

#[cfg(any(not(target_os = "macos"), test))]
pub(super) fn proxy_url_from_setting(setting: &str) -> Option<String> {
    let trimmed = setting.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (default_scheme, candidate) = if trimmed.contains('=') {
        let entries = trimmed
            .split(';')
            .filter_map(|entry| entry.split_once('='))
            .map(|(scheme, value)| (scheme.trim().to_ascii_lowercase(), value.trim()))
            .collect::<Vec<_>>();
        entries
            .iter()
            .find(|(scheme, _)| scheme == "https")
            .or_else(|| entries.iter().find(|(scheme, _)| scheme == "http"))
            .map(|(_, value)| ("http", *value))
            .or_else(|| {
                entries
                    .iter()
                    .find(|(scheme, _)| scheme == "socks")
                    .map(|(_, value)| ("socks5h", *value))
            })?
    } else {
        ("http", trimmed)
    };
    if candidate.is_empty() {
        return None;
    }
    Some(if candidate.contains("://") {
        candidate.to_string()
    } else {
        format!("{default_scheme}://{candidate}")
    })
}

#[cfg(all(
    any(target_os = "macos", windows, target_os = "linux"),
    not(debug_assertions)
))]
pub(super) fn read_autostart_config(app: &tauri::AppHandle) -> Result<Option<bool>, String> {
    app.autolaunch()
        .is_enabled()
        .map(Some)
        .map_err(|error| format!("读取开机自启状态失败：{error}"))
}

#[cfg(all(
    any(target_os = "macos", windows, target_os = "linux"),
    debug_assertions
))]
pub(super) fn read_autostart_config(_app: &tauri::AppHandle) -> Result<Option<bool>, String> {
    Ok(None)
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
pub(super) fn read_autostart_config(_app: &tauri::AppHandle) -> Result<Option<bool>, String> {
    Ok(None)
}

#[cfg(all(
    any(target_os = "macos", windows, target_os = "linux"),
    not(debug_assertions)
))]
pub(super) fn apply_autostart_config(app: &tauri::AppHandle, enabled: bool) -> Result<(), String> {
    let manager = app.autolaunch();
    let current = manager
        .is_enabled()
        .map_err(|error| format!("读取开机自启状态失败：{error}"))?;

    #[cfg(windows)]
    {
        // Windows 自启项可能仍指向旧安装目录或开发版。启用时始终刷新为当前 exe，
        // 不能只根据注册表中是否存在同名项来判断。
        if enabled {
            return manager
                .enable()
                .map_err(|error| format!("启用开机自启失败：{error}"));
        }
        if current {
            return manager
                .disable()
                .map_err(|error| format!("关闭开机自启失败：{error}"));
        }
        return Ok(());
    }

    #[cfg(not(windows))]
    match (enabled, current) {
        (true, false) => manager
            .enable()
            .map_err(|error| format!("启用开机自启失败：{error}")),
        (false, true) => manager
            .disable()
            .map_err(|error| format!("关闭开机自启失败：{error}")),
        _ => Ok(()),
    }
}

#[cfg(all(
    any(target_os = "macos", windows, target_os = "linux"),
    debug_assertions
))]
pub(super) fn apply_autostart_config(
    _app: &tauri::AppHandle,
    _enabled: bool,
) -> Result<(), String> {
    // 开发版依赖 Vite dev server，不能注册为系统自启程序。
    Ok(())
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
pub(super) fn apply_autostart_config(_app: &tauri::AppHandle, enabled: bool) -> Result<(), String> {
    if enabled {
        Err("当前平台不支持开机自启".to_string())
    } else {
        Ok(())
    }
}

#[cfg(all(windows, debug_assertions))]
pub(super) fn cleanup_legacy_debug_autostart(app: &tauri::AppHandle) -> Result<(), String> {
    use winreg::{
        RegKey,
        enums::{HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE},
    };

    const RUN_KEY: &str = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run";

    let current_exe =
        std::env::current_exe().map_err(|error| format!("读取开发版程序路径失败：{error}"))?;
    let current_exe = current_exe.to_string_lossy();
    let key = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey_with_flags(RUN_KEY, KEY_READ | KEY_SET_VALUE)
        .map_err(|error| format!("读取开机自启注册表失败：{error}"))?;

    let mut app_names = vec![app.package_info().name.clone()];
    if !app_names.iter().any(|name| name == "DnsBlackhole") {
        app_names.push("DnsBlackhole".to_string());
    }

    for app_name in app_names {
        let Ok(command) = key.get_value::<String, _>(&app_name) else {
            continue;
        };
        let registered_exe = command.trim().trim_matches('"');
        if registered_exe.eq_ignore_ascii_case(&current_exe) {
            key.delete_value(&app_name)
                .map_err(|error| format!("清理开发版开机自启项失败：{error}"))?;
        }
    }

    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn parse_scutil_proxy(output: &str) -> Option<String> {
    use std::collections::HashMap;
    let mut settings = HashMap::new();
    // 只读取顶层固定代理配置，忽略 __SCOPED__ 作用域和 PAC 脚本。
    let mut depth = 0usize;
    for line in output.lines().map(str::trim) {
        if line == "}" {
            depth = depth.saturating_sub(1);
            continue;
        }
        if line.ends_with('{') {
            depth += 1;
            continue;
        }
        if depth == 1
            && let Some((k, v)) = line.split_once(" : ")
        {
            settings.insert(k.trim(), v.trim());
        }
    }
    // 两项分别指定 HTTPS 和 HTTP 目的站使用的 HTTP 代理。
    for key in ["HTTPS", "HTTP"] {
        if settings.get(format!("{key}Enable").as_str()) != Some(&"1") {
            continue;
        }
        let Some(host) = settings.get(format!("{key}Proxy").as_str()) else {
            continue;
        };
        let Some(port) = settings
            .get(format!("{key}Port").as_str())
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
        else {
            continue;
        };
        if host.is_empty()
            || host.contains(['/', '@', '?', '#'])
            || host.chars().any(char::is_whitespace)
        {
            continue;
        }
        let host = if let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::Ipv6Addr>() {
            format!("[{ip}]")
        } else {
            host.to_string()
        };
        let value = format!("http://{host}:{port}");
        if reqwest::Url::parse(&value).is_ok() {
            return Some(value);
        }
    }
    None
}
#[cfg(test)]
mod scutil_tests {
    use super::parse_scutil_proxy;
    #[test]
    fn selects_enabled_manual_proxy_without_evaluating_pac() {
        let settings = "<dictionary> {\nProxyAutoConfigEnable : 1\nSOCKSEnable : 1\nSOCKSProxy : ::1\nSOCKSPort : 1080\nHTTPEnable : 1\nHTTPProxy : proxy.lan\nHTTPPort : 8080\nHTTPSEnable : 1\nHTTPSProxy : ::1\nHTTPSPort : 8443\n}";
        assert_eq!(
            parse_scutil_proxy(settings).as_deref(),
            Some("http://[::1]:8443")
        );
        assert_eq!(
            parse_scutil_proxy(&settings.replace("HTTPSPort : 8443", "HTTPSPort : 0")).as_deref(),
            Some("http://proxy.lan:8080")
        );
        assert_eq!(
            parse_scutil_proxy(
                &settings
                    .replace("HTTPEnable : 1", "HTTPEnable : 0")
                    .replace("HTTPSEnable : 1", "HTTPSEnable : 0")
            ),
            None
        );
        assert_eq!(
            parse_scutil_proxy("<dictionary> {\nProxyAutoConfigEnable : 1\n}"),
            None
        );
    }
}
