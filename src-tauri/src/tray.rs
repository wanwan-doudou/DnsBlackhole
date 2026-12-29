use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};

use tauri::{
    AppHandle, Emitter, Listener, Manager,
    menu::{MenuBuilder, MenuItem, MenuItemBuilder},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};

/// 托盘文案。界面语言存在前端，启动后由 `set_tray_locale` 同步过来，
/// 因此这里保留一份可切换的静态文案表，而不是把语言写进配置。
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TrayLocale {
    ZhCn,
    EnUs,
}

impl TrayLocale {
    fn from_tag(tag: &str) -> Self {
        if tag.starts_with("en") {
            Self::EnUs
        } else {
            Self::ZhCn
        }
    }

    fn show(self) -> &'static str {
        match self {
            Self::ZhCn => "显示窗口",
            Self::EnUs => "Show window",
        }
    }

    fn quit(self) -> &'static str {
        match self {
            Self::ZhCn => "退出",
            Self::EnUs => "Quit",
        }
    }

    fn pause_5m(self) -> &'static str {
        match self {
            Self::ZhCn => "暂停过滤 5 分钟",
            Self::EnUs => "Pause filtering for 5 minutes",
        }
    }

    fn pause_30m(self) -> &'static str {
        match self {
            Self::ZhCn => "暂停过滤 30 分钟",
            Self::EnUs => "Pause filtering for 30 minutes",
        }
    }

    fn pause_1h(self) -> &'static str {
        match self {
            Self::ZhCn => "暂停过滤 1 小时",
            Self::EnUs => "Pause filtering for 1 hour",
        }
    }

    fn resume(self) -> &'static str {
        match self {
            Self::ZhCn => "立即恢复过滤",
            Self::EnUs => "Resume filtering now",
        }
    }

    fn connecting(self) -> &'static str {
        match self {
            Self::ZhCn => "状态：正在连接…",
            Self::EnUs => "Status: connecting…",
        }
    }

    fn stopped(self) -> String {
        match self {
            Self::ZhCn => "状态：DNS 服务已停止".into(),
            Self::EnUs => "Status: DNS service stopped".into(),
        }
    }

    fn running(self) -> String {
        match self {
            Self::ZhCn => "状态：DNS 保护运行中".into(),
            Self::EnUs => "Status: DNS protection active".into(),
        }
    }

    fn paused_hours(self, hours: u64) -> String {
        match self {
            Self::ZhCn => format!("状态：过滤已暂停（剩余 {hours} 小时）"),
            Self::EnUs => format!("Status: filtering paused ({hours} h left)"),
        }
    }

    fn paused_minutes(self, minutes: u64) -> String {
        match self {
            Self::ZhCn => format!("状态：过滤已暂停（剩余 {minutes} 分钟）"),
            Self::EnUs => format!("Status: filtering paused ({minutes} min left)"),
        }
    }

    fn tooltip_stopped(self) -> &'static str {
        match self {
            Self::ZhCn => "DnsBlackhole · DNS 服务已停止",
            Self::EnUs => "DnsBlackhole · DNS service stopped",
        }
    }

    fn tooltip_paused(self) -> &'static str {
        match self {
            Self::ZhCn => "DnsBlackhole · 过滤已暂停",
            Self::EnUs => "DnsBlackhole · Filtering paused",
        }
    }

    fn tooltip_running(self) -> &'static str {
        match self {
            Self::ZhCn => "DnsBlackhole · DNS 保护运行中",
            Self::EnUs => "DnsBlackhole · DNS protection active",
        }
    }
}

const NAV_ITEMS: [(&str, &str, &str); 4] = [
    ("overview", "概览", "Overview"),
    ("logs", "查询日志", "Query logs"),
    ("diagnostics", "诊断与安全", "Diagnostics and security"),
    ("settings", "设置与关于", "Settings and about"),
];

#[derive(Default)]
struct Navigation {
    ready: bool,
    pending: std::collections::VecDeque<String>,
}
impl Navigation {
    fn deliver(&mut self, mut emit: impl FnMut(&str) -> bool) {
        while self.ready && self.pending.front().is_some_and(|view| emit(view)) {
            self.pending.pop_front();
        }
    }
}
/// 记录主窗口当前是否对用户可见。Windows WebView2 下 `window.hide()` 不会可靠触发
/// 前端 `document.hidden`，由 Rust 侧显式维护并通知前端暂停后台轮询。
struct MainWindowVisibility(AtomicBool);

/// 记录冷启动隐藏创建的主窗口是否已完成首次显示。
/// 无论由 `ui-ready`、托盘/单实例唤起还是超时兜底触发，首次显示只执行一次，
/// 避免用户关进托盘后又被页面重载或超时任务意外弹回。
#[derive(Default)]
struct InitialRevealState(AtomicBool);

impl InitialRevealState {
    fn claim(&self) -> bool {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    fn mark_revealed(&self) {
        self.0.store(true, Ordering::Release);
    }
}

pub fn is_main_window_visible(app: &AppHandle) -> bool {
    app.try_state::<MainWindowVisibility>()
        .is_none_or(|state| state.0.load(Ordering::Acquire))
}

pub fn set_main_window_visible(app: &AppHandle, visible: bool) {
    let changed = app
        .try_state::<MainWindowVisibility>()
        .is_none_or(|state| state.0.swap(visible, Ordering::AcqRel) != visible);
    if changed {
        let _ = app.emit_to("main", "window-visibility-changed", visible);
    }
}

pub(crate) fn reveal_main_window_once(app: &AppHandle) -> bool {
    if app.get_webview_window("main").is_none() {
        return false;
    }
    let should_reveal = app
        .try_state::<InitialRevealState>()
        .is_none_or(|state| state.claim());
    if should_reveal {
        show_main_window(app);
    }
    should_reveal
}

pub(crate) fn page_loading(app: &AppHandle) {
    if let Some(nav) = app.try_state::<Mutex<Navigation>>()
        && let Ok(mut nav) = nav.lock()
    {
        nav.ready = false;
    }
}
struct TrayRuntimeMenu {
    navigation: Vec<MenuItem<tauri::Wry>>,
    status: MenuItem<tauri::Wry>,
    pause_5m: MenuItem<tauri::Wry>,
    pause_30m: MenuItem<tauri::Wry>,
    pause_1h: MenuItem<tauri::Wry>,
    resume: MenuItem<tauri::Wry>,
    show: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
    /// 最近一次的运行状态，切换语言时用它重绘状态行，避免文案回退成"正在连接"。
    last_status: Mutex<Option<(bool, bool, Option<u64>)>>,
    locale: Mutex<TrayLocale>,
}

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let locale = TrayLocale::ZhCn;
    let show = MenuItemBuilder::with_id("show", locale.show()).build(app)?;
    let status = MenuItemBuilder::with_id("runtime_status", locale.connecting())
        .enabled(false)
        .build(app)?;
    let pause_5m = MenuItemBuilder::with_id("pause_5m", locale.pause_5m())
        .enabled(false)
        .build(app)?;
    let pause_30m = MenuItemBuilder::with_id("pause_30m", locale.pause_30m())
        .enabled(false)
        .build(app)?;
    let pause_1h = MenuItemBuilder::with_id("pause_1h", locale.pause_1h())
        .enabled(false)
        .build(app)?;
    let resume = MenuItemBuilder::with_id("resume", locale.resume())
        .enabled(false)
        .build(app)?;
    let quit = MenuItemBuilder::with_id("quit", locale.quit()).build(app)?;
    let navigation = NAV_ITEMS
        .iter()
        .map(|(id, zh, _)| MenuItemBuilder::with_id(*id, *zh).build(app))
        .collect::<tauri::Result<Vec<_>>>()?;
    app.manage(Mutex::new(Navigation::default()));
    app.manage(MainWindowVisibility(AtomicBool::new(false)));
    app.manage(InitialRevealState::default());
    let handle = app.clone();
    app.listen("ui-ready", move |_| {
        let _ = reveal_main_window_once(&handle);
        let visible = is_main_window_visible(&handle);
        let _ = handle.emit_to("main", "window-visibility-changed", visible);
        let nav = handle.state::<Mutex<Navigation>>();
        if let Ok(mut nav) = nav.lock() {
            nav.ready = true;
            nav.deliver(|view| handle.emit_to("main", "navigate-view", view).is_ok());
        }
    });
    let mut menu = MenuBuilder::new(app)
        .item(&status)
        .separator()
        .item(&pause_5m)
        .item(&pause_30m)
        .item(&pause_1h)
        .item(&resume)
        .separator()
        .item(&show);
    for item in &navigation {
        menu = menu.item(item);
    }
    let menu = menu.separator().item(&quit).build()?;

    app.manage(TrayRuntimeMenu {
        navigation,
        status,
        pause_5m,
        pause_30m,
        pause_1h,
        resume,
        show,
        quit,
        last_status: Mutex::new(None),
        locale: Mutex::new(locale),
    });

    let mut builder = TrayIconBuilder::with_id("main")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("DnsBlackhole")
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "quit" => app.exit(0),
            "pause_5m" | "pause_30m" | "pause_1h" | "resume" => {
                crate::desktop::health::action(app, event.id().as_ref());
            }
            view if NAV_ITEMS.iter().any(|(id, _, _)| *id == view) => {
                show_main_window(app);
                let nav = app.state::<Mutex<Navigation>>();
                if let Ok(mut nav) = nav.lock() {
                    nav.pending.push_back(view.into());
                    nav.deliver(|v| app.emit_to("main", "navigate-view", v).is_ok());
                }
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

/// 切换托盘语言。界面加载完成和用户改语言时各调用一次。
pub fn set_locale(app: &AppHandle, tag: &str) -> tauri::Result<()> {
    let menu = app.state::<TrayRuntimeMenu>();
    let locale = TrayLocale::from_tag(tag);
    {
        let Ok(mut current) = menu.locale.lock() else {
            return Ok(());
        };
        if *current == locale {
            return Ok(());
        }
        *current = locale;
    }
    for (item, (_, zh, en)) in menu.navigation.iter().zip(NAV_ITEMS) {
        item.set_text(if locale == TrayLocale::ZhCn { zh } else { en })?;
    }
    menu.show.set_text(locale.show())?;
    menu.quit.set_text(locale.quit())?;
    menu.pause_5m.set_text(locale.pause_5m())?;
    menu.pause_30m.set_text(locale.pause_30m())?;
    menu.pause_1h.set_text(locale.pause_1h())?;
    menu.resume.set_text(locale.resume())?;

    let last = menu.last_status.lock().ok().and_then(|value| *value);
    match last {
        Some((running, paused, until)) => update_runtime_status(app, running, paused, until),
        None => menu.status.set_text(locale.connecting()),
    }
}

pub fn update_runtime_status(
    app: &AppHandle,
    running: bool,
    protection_paused: bool,
    paused_until: Option<u64>,
) -> tauri::Result<()> {
    let menu = app.state::<TrayRuntimeMenu>();
    let locale = menu
        .locale
        .lock()
        .map(|value| *value)
        .unwrap_or(TrayLocale::ZhCn);
    if let Ok(mut last) = menu.last_status.lock() {
        *last = Some((running, protection_paused, paused_until));
    }
    let status = if !running {
        locale.stopped()
    } else if protection_paused {
        let remaining = paused_until
            .map(|deadline| deadline.saturating_sub(unix_now()))
            .unwrap_or_default();
        if remaining >= 3600 {
            locale.paused_hours(remaining.div_ceil(3600))
        } else {
            locale.paused_minutes(remaining.div_ceil(60))
        }
    } else {
        locale.running()
    };
    menu.status.set_text(status)?;
    menu.pause_5m.set_enabled(running && !protection_paused)?;
    menu.pause_30m.set_enabled(running && !protection_paused)?;
    menu.pause_1h.set_enabled(running && !protection_paused)?;
    menu.resume.set_enabled(running && protection_paused)?;
    if let Some(tray) = app.tray_by_id("main") {
        let tooltip = if !running {
            locale.tooltip_stopped()
        } else if protection_paused {
            locale.tooltip_paused()
        } else {
            locale.tooltip_running()
        };
        tray.set_tooltip(Some(tooltip))?;
    }
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub fn show_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        if let Some(state) = app.try_state::<InitialRevealState>() {
            state.mark_revealed();
        }
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        set_main_window_visible(app, true);
        crate::desktop::health::notify(app);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cold_navigation_replays_in_order_and_retains_failed_delivery() {
        let mut nav = Navigation::default();
        nav.pending.extend(["logs".into(), "settings".into()]);
        nav.deliver(|_| panic!("前端尚未就绪"));
        nav.ready = true;
        nav.deliver(|_| false);
        assert_eq!(nav.pending.len(), 2);
        let mut delivered = Vec::new();
        nav.deliver(|s| {
            delivered.push(s.to_owned());
            true
        });
        assert_eq!(delivered, ["logs", "settings"]);
        assert!(nav.pending.is_empty());
    }

    #[test]
    fn initial_reveal_triggers_once_and_respects_manual_show() {
        let state = InitialRevealState::default();
        assert!(state.claim());
        assert!(!state.claim());

        let manual = InitialRevealState::default();
        manual.mark_revealed();
        assert!(!manual.claim());
    }

    #[test]
    fn main_window_starts_hidden_in_tauri_conf() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json"))
            .expect("tauri.conf.json 应为有效 JSON");
        let main = conf["app"]["windows"]
            .as_array()
            .and_then(|windows| windows.iter().find(|w| w["label"] == "main"))
            .expect("tauri.conf.json 应包含 main 主窗口");
        assert_eq!(main["visible"], serde_json::Value::Bool(false));
    }
}
