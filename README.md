<div align="center">

<img src="src-tauri/icons/128x128.png" alt="DnsBlackhole" width="76" height="76" />

# DnsBlackhole

**面向 Windows 与 macOS 的轻量本地 DNS 转发、广告过滤与网络诊断桌面工具**

使用 Rust、React 19、TypeScript 与 Tauri 2 构建 · 后台系统服务常驻守护，关闭界面不中断解析

[下载最新版](https://github.com/wanwan-doudou/DnsBlackhole/releases/latest) · [发布记录](https://github.com/wanwan-doudou/DnsBlackhole/releases) · [界面预览](#界面预览) · [快速开始](#快速开始) · [MIT License](LICENSE)

</div>

---

DnsBlackhole 共用一套高性能 Rust DNS 内核，集成了加密上游（DoH / DoT / DoQ）、远程黑名单订阅、自定义规则、本地 DNS 重写、缓存预取、查询日志、客户端策略、全链路诊断与本机系统 DNS 一键接管能力。

你可以按需覆盖两种使用范围：

- **保护当前电脑**：一键接管本机系统 DNS（自动备份原网卡 DNS 设置，随时一键恢复），无需手工改网络配置。
- **保护整个局域网**：在常开电脑上监听局域网地址并放行 53 端口，让路由器 / DHCP 或局域网设备将 DNS 指向本机即可。

> DnsBlackhole 是面向个人电脑和家庭 / 小型网络的本地 DNS 转发与过滤工具，不是面向公网的权威 DNS 或递归解析器。

## 界面预览

### 守护概览（支持浅色 / 深色主题自动适配）

首页以四步保护链路直观呈现后台服务、DNS 解析引擎、本机系统 DNS 接管与过滤规则状态，下方汇总查询量、拦截率、缓存命中率、DNS 报文流量趋势与热门域名排行。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/overview-light.png" />
  <img alt="DnsBlackhole 守护概览" src="docs/screenshots/overview-light.png" />
</picture>

### 查询日志与规则检查器

支持按域名、客户端、状态实时筛选与导出；点击任意记录即可展开右侧详情检查器，查看规则命中链、应答记录与耗时，并支持一键放行、添加重写或发起深度诊断。

[![DnsBlackhole 查询日志与详情检查器](docs/screenshots/query-logs.png)](docs/screenshots/query-logs.png)

<details>
<summary><strong>查看更多界面截图（深色模式 / 客户端与策略 / 过滤与重写 / DNS 引擎 / 全链路诊断 / 设置）</strong></summary>

<br />

| macOS 深色主题概览 | 全链路 DNS 诊断 |
| --- | --- |
| [![macOS 深色主题守护概览](docs/screenshots/overview-dark.png)](docs/screenshots/overview-dark.png) | [![全链路分步 DNS 诊断](docs/screenshots/diagnostics.png)](docs/screenshots/diagnostics.png) |

| 客户端与策略 | 过滤与重写 |
| --- | --- |
| [![活跃设备洞察与策略计划](docs/screenshots/clients.png)](docs/screenshots/clients.png) | [![远程黑名单订阅与精选规则目录](docs/screenshots/filtering.png)](docs/screenshots/filtering.png) |

| DNS 引擎与加密上游 | 设置、系统服务与本机 DNS 接管 |
| --- | --- |
| [![加密上游与监听分流配置](docs/screenshots/dns-engine.png)](docs/screenshots/dns-engine.png) | [![系统服务管理与数据目录迁移](docs/screenshots/settings.png)](docs/screenshots/settings.png) |

</details>

## 支持平台与安装包

| 平台 | 发布产物 | 运行要求 | 后台服务与系统集成 |
| --- | --- | --- | --- |
| **Windows（x64）** | `DnsBlackhole_<版本>_x64_en-US.msi`（推荐）<br />`DnsBlackhole_<版本>_x64-setup.exe`（NSIS） | Windows 10 / 11 x64 | 自动注册独立 Windows 系统服务，开机守护 53 端口；支持按网卡备份与恢复系统 DNS；NSIS 版支持应用内在线更新 |
| **macOS（Universal）** | `DnsBlackhole_<版本>_universal.dmg` | Apple 芯片（arm64）或 Intel（x64）Mac | 通过 `SMAppService` 注册系统级 LaunchDaemon；支持多网络服务事务化系统 DNS 接管与系统代理自动识别 |

> **Windows 安装包选择建议**：优先使用 **MSI**（Windows 原生安装器，适合日常安装与企业部署，可避免第三方杀毒软件误报 NSIS 插件）；如需在应用内直接在线更新，可使用 **NSIS**（`*-setup.exe`）。

## 快速开始

### Windows

1. 打开 [最新 Release](https://github.com/wanwan-doudou/DnsBlackhole/releases/latest)，下载 `DnsBlackhole_<版本>_x64_en-US.msi`（或 `DnsBlackhole_<版本>_x64-setup.exe`）。
2. 双击完成安装，安装程序会自动注册并启动 `DnsBlackholeService` 后台服务（关闭桌面窗口不会停止 DNS 解析）。
3. 打开 **DnsBlackhole**，进入 **过滤与重写**，点击 **立即更新全部** 下载并编译已启用的远程黑名单。
4. 回到 **概览**（或 **设置与关于**），点击 **一键接管 DNS** 将本机网卡指向 DnsBlackhole；卸载或点击 **恢复 DNS** 时会自动还原原 DNS 设置。

### macOS

1. 打开 [最新 Release](https://github.com/wanwan-doudou/DnsBlackhole/releases/latest)，下载 `DnsBlackhole_<版本>_universal.dmg`，将应用拖入 **应用程序** 文件夹。
2. 首次打开若系统提示无法验证开发者（自签名版本未经 Apple 公证），请前往 **系统设置 → 隐私与安全性** 点击 **仍要打开**，或在终端执行：
   ```bash
   xattr -cr /Applications/DnsBlackhole.app
   ```
3. 启动应用后，在 **概览** 或 **设置与关于** 点击 **安装或修复** 注册后台 LaunchDaemon，并前往 **系统设置 → 通用 → 登录项与扩展** 批准 **DnsBlackhole**。
4. 在 **过滤与重写** 更新已启用的远程清单，随后点击 **一键接管 DNS** 即可启用本机系统保护。

### 共享给局域网设备

1. 在 **DNS 引擎** 确认监听地址为 `0.0.0.0:53`（以及按需启用 IPv6 `[::]:53`），并在 **客户端与策略** 中核对允许访问的局域网段。
2. 在系统防火墙中放行 53 端口的 UDP / TCP 入站流量（Windows 不会自动创建防火墙入站规则）。
3. 将路由器 DHCP 下发的 DNS 地址（或其它设备的 DNS 设置）指向 **概览** 右上角显示的本机局域网 IP 即可。

## 核心功能

### 加密上游与分流路由

- 支持普通 UDP DNS、**DoH**（`https://`）、**DoT**（`tls://`）与 **DoQ**（`quic://`），内置常用加密上游精选目录。
- 支持独立的 Fallback 后备服务器与纯 IP Bootstrap DNS（避免解析上游域名时产生循环依赖）。
- 支持 **负载均衡**、**并行请求** 和 **最快的 IP 地址** 三种调度策略，以及上游 DNSSEC 验证检查（AD / SERVFAIL）。
- 支持按域名规则与按客户端 IP / CIDR 指定专用上游分流。

### 过滤清单与本地重写

- 管理远程过滤清单，内置精选规则目录，支持定时自动更新与系统代理下载；更新失败自动保留上一份有效缓存。
- 支持自定义黑名单、放行规则（allowlist）、`$important`、`$badfilter`、`$dnstype` 与 `$denyallow`。
- 支持 A、AAAA、CNAME、TXT、MX、SRV、PTR 与 RCODE 类型的本地 DNS 重写，提供表格与文本双视图无损切换，可选并入系统 `hosts`。
- 支持零地址、NXDOMAIN、REFUSED 与自定义 IP 拦截响应；规则与重写保存后热更新，无需重启 DNS 服务。

### 查询日志、流量统计与客户端策略

- 查询日志支持多维筛选、排序、稳定游标分页、保存视图、CSV 导出与右侧详情检查器。
- 仪表盘提供查询量、拦截率、缓存命中率、上下行与缓存节省流量统计，以及请求/拦截域名与客户端排行。
- 客户端中心聚合活跃设备洞察（本地私有 PTR 反查，绝不向公共 DNS 泄露内网地址），支持设备别名、策略组、周期计划、内置家庭保护与每客户端限速。

### 全链路诊断、安全防护与桌面体验

- 内置全链路 DNS 诊断器与 `Ctrl/Cmd + K` 命令面板，覆盖 11 种常见记录类型，分阶段展示访问控制、重写、规则、分流、缓存与上游响应结果。
- 默认开启 DNS Rebinding 防护、CNAME Cloaking 检测与私有地址本地反查保护；支持导出严格脱敏的诊断报告。
- 支持浅色 / 深色主题与中英文零刷新切换（保留未保存草稿）、底部悬浮保存条、Watchdog 异常自恢复、数据目录迁移与只读监控指标接口。

## 规则语法速查

支持常见 AdGuard Home 过滤规则子集：

| 语法示例 | 行为说明 |
| --- | --- |
| `\|\|example.org^` | 拦截域名及其全部子域名 |
| `@@\|\|example.org^` | 放行域名及其全部子域名 |
| `0.0.0.0 example.org` | hosts 风格域名拦截 |
| `*.example.org` | 拦截域名及其全部子域名 |
| `example.org` | 仅拦截精确域名 |
| `$important` | 提高规则优先级 |
| `$badfilter` | 禁用完全匹配的目标规则 |
| `$dnstype=A\|AAAA` | 仅对指定 DNS 记录类型生效 |
| `$denyallow=safe.example.org` | 从父域匹配中排除指定域名 |
| `$dnsrewrite=1.2.3.4` | 返回指定 IP 重写结果 |
| `$dnsrewrite=NOERROR;TXT;hello` | 使用完整 DNS 重写格式 |

> 正则表达式与未知高级修饰符暂不支持，编译时会自动忽略并计入规则分析统计。

## 默认安全边界

- 默认监听 `0.0.0.0:53` 与 `[::]:53`，默认仅允许回环、私有 IPv4、ULA IPv6 与链路本地 IPv6 客户端访问；请勿将本工具直接暴露到公网。
- 若仅保护当前电脑，可在 **DNS 引擎** 中将 IPv4 监听地址收窄为 `127.0.0.1`、IPv6 收窄为 `::1`。
- 远程过滤清单与 DoH 默认仅允许 HTTPS，HTTP 需显式开启。

## 验证 DNS 解析

不修改系统 DNS 时，也可以直接向本机 53 端口发起测试查询：

```powershell
# Windows (PowerShell)
nslookup -port=53 example.com 127.0.0.1
```

```bash
# macOS (Terminal)
dig @127.0.0.1 -p 53 example.com
```

## 本地开发

使用 `.node-version` 指定的 Node.js、`package.json` 指定的 pnpm 与 `rust-toolchain.toml` 指定的 Rust 工具链，并安装 Tauri 2 对应系统依赖。

```bash
pnpm install
pnpm tauri:dev
```

常用检查与测试命令：

```bash
pnpm test
pnpm build
python scripts/check-i18n.py
python scripts/check-controls.py
python scripts/check-api-parity.py
cargo test --manifest-path src-tauri/Cargo.toml
cargo fmt --manifest-path src-tauri/Cargo.toml --all -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
```

DNS 热路径性能基准：

```bash
cargo bench --manifest-path src-tauri/Cargo.toml --features bench --bench dns_hot_path
```

## License

本项目采用 [MIT License](LICENSE)。
