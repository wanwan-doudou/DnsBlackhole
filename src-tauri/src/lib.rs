#[cfg(feature = "bench")]
pub mod bench_api;

// Unix 桌面通过 IPC 访问守护进程，核心代码同时供独立服务和桌面 DTO 使用。
mod config;
mod database;
mod dns;
mod filters;
mod platform;
mod presets;
mod service_core;
mod storage;

#[cfg(any(feature = "desktop", feature = "system-service"))]
mod config_transfer;
#[cfg(all(feature = "system-service", target_os = "linux"))]
pub mod headless;
mod performance;
pub mod privileged_bridge;
#[cfg(feature = "desktop")]
mod tray;
#[cfg(any(
    all(feature = "web-admin", target_os = "linux"),
    all(test, feature = "web-admin")
))]
mod web_admin;
#[cfg(any(
    all(feature = "web-admin", target_os = "linux"),
    all(test, feature = "web-admin")
))]
mod web_auth;

#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "desktop")]
pub use desktop::run;
