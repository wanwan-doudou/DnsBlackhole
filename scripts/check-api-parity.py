# -*- coding: utf-8 -*-
"""静态校验前端 src/api.ts 与后端 src-tauri/ 的接口契约一致性。

检查两项：
1. WEB_ROUTES 中的所有 Web Admin 路径都在 src-tauri/src/web_admin.rs 中注册；
2. src/api.ts 中所有通过 timedInvoke() 调用的桌面命令（排除纯 Web 路由）都在后端
   tauri::generate_handler![...] 中注册。
"""
import glob
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API_TS = os.path.join(ROOT, "src", "api.ts")
WEB_ADMIN_RS = os.path.join(ROOT, "src-tauri", "src", "web_admin.rs")
RUST_SRC_DIR = os.path.join(ROOT, "src-tauri", "src")

WEB_ONLY_COMMANDS = {
    "get_web_version",
    "get_web_auth_state",
    "web_auth_setup",
    "web_auth_login",
    "web_auth_logout",
    "web_auth_change_password",
    "import_config_content",
    "export_diagnostic_report",
}


def extract_web_routes(api_text: str) -> dict[str, tuple[str, str]]:
    block_match = re.search(
        r"export const WEB_ROUTES: Record<string, WebRoute> = \{(.*?)\n\};",
        api_text,
        re.DOTALL,
    )
    if not block_match:
        raise RuntimeError("未在 src/api.ts 中找到 WEB_ROUTES 定义")
    block = block_match.group(1)
    routes = {}
    for m in re.finditer(
        r"(\w+):\s*\{[^}]*method:\s*\"(\w+)\"[^}]*path:\s*\"([^\"]+)\"",
        block,
        re.DOTALL,
    ):
        routes[m.group(1)] = (m.group(2), m.group(3))
    return routes


def extract_invoked_commands(api_text: str) -> set[str]:
    return set(re.findall(r'timedInvoke<[^>]+>\(\s*"([^"]+)"', api_text))


def extract_rust_handlers() -> set[str]:
    handlers = set()
    for path in glob.glob(os.path.join(RUST_SRC_DIR, "**", "*.rs"), recursive=True):
        text = io.open(path, encoding="utf-8").read()
        for m in re.finditer(r"tauri::generate_handler!\[(.*?)\]", text, re.DOTALL):
            body = re.sub(r"//.*", "", m.group(1))
            for item in re.findall(r"(?:[\w:]+::)?(\w+)\s*(?:,|$)", body):
                if item:
                    handlers.add(item)
    return handlers


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    api_text = io.open(API_TS, encoding="utf-8").read()
    web_admin_text = io.open(WEB_ADMIN_RS, encoding="utf-8").read()

    web_routes = extract_web_routes(api_text)
    invoked = extract_invoked_commands(api_text)
    rust_handlers = extract_rust_handlers()

    missing_web = []
    for cmd, (method, route_path) in sorted(web_routes.items()):
        if f'"{route_path}"' not in web_admin_text:
            missing_web.append(f"  - {cmd}: {method} {route_path}")

    desktop_cmds = sorted(cmd for cmd in invoked if cmd not in WEB_ONLY_COMMANDS)
    missing_tauri = [f"  - {cmd}" for cmd in desktop_cmds if cmd not in rust_handlers]

    print(
        f"检查 Web 路由 {len(web_routes)} 条、桌面命令 {len(desktop_cmds)} 条"
        f"（后端已注册 handler {len(rust_handlers)} 条）"
    )
    if missing_web:
        print("缺少 Web Admin 路由：")
        print("\n".join(missing_web))
    if missing_tauri:
        print("缺少 Tauri invoke handler：")
        print("\n".join(missing_tauri))

    if missing_web or missing_tauri:
        return 1
    print("前后端接口契约检查通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
