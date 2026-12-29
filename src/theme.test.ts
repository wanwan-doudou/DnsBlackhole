// @vitest-environment happy-dom
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import indexHtml from "../index.html?raw";

const { setThemeMock } = vi.hoisted(() => ({
  setThemeMock: vi.fn<(_theme: "light" | "dark" | null) => Promise<void>>(),
}));

vi.mock("@tauri-apps/api/window", () => ({
  getCurrentWindow: () => ({
    setTheme: setThemeMock,
  }),
}));

import { applyTheme, whenWindowThemeSynced } from "./theme";

describe("主题同步与首帧防闪白", () => {
  const win = window as Window & { __TAURI_INTERNALS__?: unknown };

  beforeEach(() => {
    setThemeMock.mockReset();
    delete win.__TAURI_INTERNALS__;
    document.documentElement.removeAttribute("data-theme");
  });

  afterEach(() => {
    delete win.__TAURI_INTERNALS__;
    vi.useRealTimers();
  });

  it("非桌面环境下 whenWindowThemeSynced 立即完成且不调用原生 setTheme", async () => {
    applyTheme("dark");
    expect(document.documentElement.dataset.theme).toBe("dark");
    await whenWindowThemeSynced(150);
    expect(setThemeMock).not.toHaveBeenCalled();
  });

  it("桌面环境下等待原生窗口 setTheme 完成后再放行，卡顿时按超时兜底", async () => {
    vi.useFakeTimers();
    win.__TAURI_INTERNALS__ = {};

    let resolveTheme!: () => void;
    setThemeMock.mockImplementationOnce(
      () =>
        new Promise<void>((resolve) => {
          resolveTheme = resolve;
        }),
    );

    applyTheme("dark");
    expect(setThemeMock).toHaveBeenCalledWith("dark");

    let settled = false;
    const synced = whenWindowThemeSynced(150).then(() => {
      settled = true;
    });

    await Promise.resolve();
    expect(settled).toBe(false);

    resolveTheme();
    await synced;
    expect(settled).toBe(true);

    // 若底层 setTheme 永不返回，必须在超时后放行，避免阻塞首次窗口显示。
    setThemeMock.mockImplementationOnce(() => new Promise<void>(() => {}));
    applyTheme("light");
    let timedOut = false;
    const fallback = whenWindowThemeSynced(150).then(() => {
      timedOut = true;
    });
    await vi.advanceTimersByTimeAsync(150);
    await fallback;
    expect(timedOut).toBe(true);
  });

  it("index.html 内联浅色/深色首帧底色且与 tokens.css 一致", () => {
    expect(indexHtml).toContain("background-color: #f5f7f9;");
    expect(indexHtml).toContain("background-color: #0f1419;");
    expect(indexHtml).toContain("@media (prefers-color-scheme: dark)");
    expect(indexHtml).toContain('html[data-theme="dark"]');
  });
});
