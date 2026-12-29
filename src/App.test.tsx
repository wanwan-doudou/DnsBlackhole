/**
 * @vitest-environment happy-dom
 * @vitest-environment-options { "url": "http://localhost/?preview=windows" }
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, configure, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "./App";
import { setLocalePreference } from "./i18n";
import { AppProvider } from "./store/AppContext";

function installMatchMediaStub() {
  Object.defineProperty(window, "matchMedia", {
    writable: true,
    value: vi.fn().mockImplementation((query: string) => ({
      matches: false,
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    })),
  });
}

describe("桌面平台 React UI 核心交互集成测试", () => {
  beforeAll(() => {
    // 共享 CI 机高并发执行时，首次懒加载并转译次级视图模块可能超过默认 1000ms。
    configure({ asyncUtilTimeout: 5000 });
  });

  beforeEach(() => {
    installMatchMediaStub();
    window.localStorage.clear();
    setLocalePreference("zh-CN");
  });

  afterEach(() => {
    cleanup();
  });

  it("首屏渲染四步保护链路、局域网 DNS 地址与核心指标", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    expect(await screen.findByText("守护概览")).toBeTruthy();
    expect(await screen.findByText("1. 后台系统服务")).toBeTruthy();
    expect(screen.getByText("2. DNS 解析引擎")).toBeTruthy();
    expect(screen.getByText("3. 本机系统 DNS")).toBeTruthy();
    expect(screen.getByText("4. 规则过滤保护")).toBeTruthy();
    expect(await screen.findByText("192.168.1.12")).toBeTruthy();
  });

  it("零刷新切换中英文时保留未保存配置草稿与悬浮保存条", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    // 切到 DNS 引擎修改监听端口以制造未保存草稿
    fireEvent.click(screen.getByRole("button", { name: "DNS 引擎" }));
    const portInput = (await screen.findByLabelText("监听端口")) as HTMLInputElement;
    fireEvent.change(portInput, { target: { value: "5353" } });

    expect(await screen.findByRole("region", { name: "未保存的配置更改" })).toBeTruthy();

    // 零刷新切换为英文，验证文案即时切换且草稿数值与保存条完整保留
    act(() => {
      setLocalePreference("en-US");
    });

    expect(await screen.findByRole("region", { name: "Unsaved configuration changes" })).toBeTruthy();
    expect(screen.getByText(/1 unsaved configuration changes/)).toBeTruthy();
    expect((screen.getByLabelText("Listen port") as HTMLInputElement).value).toBe("5353");
  });

  it("支持 Ctrl+K 命令面板输入域名直达全链路诊断", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    fireEvent.keyDown(window, { key: "k", ctrlKey: true });
    const paletteInput = await screen.findByPlaceholderText("输入页面名称、快捷动作或域名（直接诊断）…");
    fireEvent.change(paletteInput, { target: { value: "ads.example.com" } });

    const diagOption = await screen.findByText("诊断域名：ads.example.com");
    fireEvent.click(diagOption);

    await waitFor(() => {
      expect(screen.getByText("全链路 DNS 诊断器")).toBeTruthy();
    });
    const domainInput = (await screen.findByLabelText("测试域名或反查 IP")) as HTMLInputElement;
    expect(domainInput.value).toBe("ads.example.com");
  });

  it("查询日志支持点击条目展开右侧详情检查器抽屉", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    fireEvent.click(screen.getByRole("button", { name: "查询日志" }));
    const domainCell = await screen.findByText("doubleclick.net");
    fireEvent.click(domainCell);

    expect(await screen.findByRole("dialog", { name: "查询详情检查器" })).toBeTruthy();
    expect(screen.getByText("规则命中链")).toBeTruthy();
    expect(screen.getByRole("button", { name: /一键放行/ })).toBeTruthy();

    // Esc 键关闭右侧检查器抽屉
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "查询详情检查器" })).toBeNull();
    });
  });

  it("过滤与重写支持展开精选目录并无损切换 DNS 重写双视图", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    fireEvent.click(screen.getByRole("button", { name: "过滤与重写" }));
    fireEvent.click(await screen.findByRole("button", { name: /精选规则目录/ }));
    expect(await screen.findByText("一键订阅权威过滤清单")).toBeTruthy();

    // 切换到 DNS 重写页签，添加一条结构化记录后切换原始文本视图验证无损同步
    fireEvent.click(screen.getByRole("tab", { name: "DNS 重写" }));
    fireEvent.change(await screen.findByLabelText("域名模式"), { target: { value: "printer.lan" } });
    fireEvent.change(screen.getByLabelText("目标 IP 或记录"), { target: { value: "192.168.1.77" } });
    fireEvent.click(screen.getByRole("button", { name: /添加重写/ }));

    fireEvent.click(screen.getByRole("button", { name: /原始文本/ }));
    const rawEditor = (await screen.findByLabelText("DNS 重写原始配置")) as HTMLTextAreaElement;
    expect(rawEditor.value).toContain("printer.lan 192.168.1.77");
  });

  it("存在系统 DNS 原始备份时，打开恢复弹窗默认选中“按接管前配置恢复（推荐）”", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    // 等待异步平台与系统 DNS 备份数据加载完成后点击“恢复 DNS”
    const restoreBtn = await screen.findByRole("button", { name: "恢复 DNS" });
    fireEvent.click(restoreBtn);

    const originalOption = await screen.findByRole("button", { name: /按接管前配置恢复（推荐）/ });
    const dhcpOption = screen.getByRole("button", { name: /自动获取（DHCP）/ });
    expect(originalOption.className).toContain("selected");
    expect(dhcpOption.className).not.toContain("selected");
  });

  it("查询日志一键放行规则仅合并规则字段，不清空其他页面的未保存配置草稿", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    // 在 DNS 引擎修改监听端口制造未保存草稿
    fireEvent.click(screen.getByRole("button", { name: "DNS 引擎" }));
    const portInput = (await screen.findByLabelText("监听端口")) as HTMLInputElement;
    fireEvent.change(portInput, { target: { value: "5353" } });
    expect(await screen.findByRole("region", { name: "未保存的配置更改" })).toBeTruthy();

    // 切到查询日志执行一键放行
    fireEvent.click(screen.getByRole("button", { name: "查询日志" }));
    fireEvent.click(await screen.findByText("doubleclick.net"));
    fireEvent.click(await screen.findByRole("button", { name: /一键放行/ }));

    expect(await screen.findByText("已更新 doubleclick.net 规则并热生效")).toBeTruthy();

    // 关闭详情抽屉并返回 DNS 引擎确认未保存的端口草稿完好保留
    fireEvent.keyDown(window, { key: "Escape" });
    fireEvent.click(screen.getByRole("button", { name: "DNS 引擎" }));
    expect(((await screen.findByLabelText("监听端口")) as HTMLInputElement).value).toBe("5353");
  });

  it("黑名单订阅页支持直接切换下载代理模式并配置 SOCKS5 地址", async () => {
    render(
      <AppProvider>
        <App />
      </AppProvider>,
    );

    await screen.findByText("守护概览");

    fireEvent.click(screen.getByRole("button", { name: "过滤与重写" }));
    const proxySelect = await screen.findByRole("button", { name: "订阅下载代理" });

    // 切换到“直接连接”
    fireEvent.click(proxySelect);
    fireEvent.click(await screen.findByRole("option", { name: "直接连接" }));
    expect(await screen.findByText("所有远程清单均直接连接下载，不经过代理")).toBeTruthy();

    // 切换到“自定义代理”并输入 SOCKS5H 地址
    fireEvent.click(proxySelect);
    fireEvent.click(await screen.findByRole("option", { name: "自定义代理" }));
    const urlInput = (await screen.findByLabelText("自定义代理地址")) as HTMLInputElement;
    fireEvent.change(urlInput, { target: { value: "socks5h://127.0.0.1:7897" } });
    expect(urlInput.value).toBe("socks5h://127.0.0.1:7897");
    expect(await screen.findByRole("region", { name: "未保存的配置更改" })).toBeTruthy();
  });

  it("启动自动检查发现新版本时全局弹窗，支持稍后保留角标与跳过此版本", async () => {
    const previousHref = window.location.href;
    window.history.replaceState({}, "", "/?preview=windows&previewUpdate=1");
    try {
      render(
        <AppProvider>
          <App />
        </AppProvider>,
      );

      // 自动检查触发全局更新弹窗，展示新版本号和结构化更新说明
      const dialog = await screen.findByRole("dialog", { name: /发现新版本/ });
      expect(dialog.textContent).toContain("v0.4.0");
      expect(dialog.textContent).toContain("新增功能");

      // 点击“稍后”关闭弹窗，但侧栏“设置与关于”保留“新”角标
      fireEvent.click(screen.getByRole("button", { name: "稍后" }));
      await waitFor(() => {
        expect(screen.queryByRole("dialog", { name: /发现新版本/ })).toBeNull();
      });
      const settingsNav = screen.getByRole("button", { name: /设置与关于/ });
      expect(settingsNav.textContent).toContain("新");

      // 进入“设置与关于 -> 关于与更新”，可重新打开更新弹窗并点击“跳过此版本”
      fireEvent.click(settingsNav);
      fireEvent.click(await screen.findByRole("tab", { name: /关于与更新/ }));
      fireEvent.click(await screen.findByRole("button", { name: /立即查看并更新/ }));
      expect(await screen.findByRole("dialog", { name: /发现新版本/ })).toBeTruthy();

      fireEvent.click(screen.getByRole("button", { name: "跳过此版本" }));
      await waitFor(() => {
        expect(screen.queryByRole("dialog", { name: /发现新版本/ })).toBeNull();
      });
      expect(screen.getByRole("button", { name: /设置与关于/ }).textContent).not.toContain("新");
      expect(await screen.findByText("已跳过版本 v0.4.0")).toBeTruthy();

      // 点击“恢复提醒”清除已跳过版本
      fireEvent.click(screen.getByRole("button", { name: "恢复提醒" }));
      await waitFor(() => {
        expect(screen.queryByText("已跳过版本 v0.4.0")).toBeNull();
      });
      expect(screen.getByRole("button", { name: /设置与关于/ }).textContent).toContain("新");
    } finally {
      window.history.replaceState({}, "", previousHref);
    }
  });
});
