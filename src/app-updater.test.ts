/**
 * @vitest-environment happy-dom
 */
import { beforeEach, describe, expect, it } from "vitest";
import {
  AUTO_UPDATE_CHECK_INTERVAL_MS,
  IDLE_UPDATE_PROGRESS,
  accumulateDownloadProgress,
  formatUpdateBytes,
  getAutoCheckUpdatePreference,
  getLastUpdateCheckAt,
  getSkippedUpdateVersion,
  parseReleaseNoteBlocks,
  setAutoCheckUpdatePreference,
  setLastUpdateCheckAt,
  setSkippedUpdateVersion,
  shouldAutoOpenUpdateDialog,
  shouldRunAutoUpdateCheck,
} from "./app-updater";

describe("app-updater", () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  it("持久化自动检查开关、跳过版本与上次检查时间", () => {
    expect(getAutoCheckUpdatePreference()).toBe(true);
    setAutoCheckUpdatePreference(false);
    expect(getAutoCheckUpdatePreference()).toBe(false);

    expect(getSkippedUpdateVersion()).toBeNull();
    setSkippedUpdateVersion("0.4.0");
    expect(getSkippedUpdateVersion()).toBe("0.4.0");
    setSkippedUpdateVersion(null);
    expect(getSkippedUpdateVersion()).toBeNull();

    expect(getLastUpdateCheckAt()).toBe(0);
    setLastUpdateCheckAt(1_700_000_000_000);
    expect(getLastUpdateCheckAt()).toBe(1_700_000_000_000);
  });

  it("按运行形态、开关和 6 小时节流决定是否触发自动检查", () => {
    const now = 1_800_000_000_000;
    const base = {
      isDesktop: true,
      isPreview: false,
      isDev: false,
      autoCheckEnabled: true,
      lastCheckedAt: 0,
      now,
    };

    expect(shouldRunAutoUpdateCheck(base)).toBe(true);
    expect(shouldRunAutoUpdateCheck({ ...base, isDesktop: false })).toBe(false);
    expect(shouldRunAutoUpdateCheck({ ...base, isPreview: true })).toBe(false);
    expect(shouldRunAutoUpdateCheck({ ...base, isDev: true })).toBe(false);
    expect(shouldRunAutoUpdateCheck({ ...base, autoCheckEnabled: false })).toBe(false);

    // 6 小时内不重复自动检查，超过 6 小时后恢复
    expect(shouldRunAutoUpdateCheck({ ...base, lastCheckedAt: now - AUTO_UPDATE_CHECK_INTERVAL_MS + 1000 })).toBe(
      false,
    );
    expect(shouldRunAutoUpdateCheck({ ...base, lastCheckedAt: now - AUTO_UPDATE_CHECK_INTERVAL_MS })).toBe(true);
  });

  it("跳过版本与本会话稍后提醒会抑制同一版本自动弹窗，新版本恢复弹出", () => {
    const dismissed = new Set<string>(["0.4.0"]);
    expect(
      shouldAutoOpenUpdateDialog({
        version: "0.4.0",
        skippedVersion: null,
        dismissedVersions: dismissed,
      }),
    ).toBe(false);
    expect(
      shouldAutoOpenUpdateDialog({
        version: "0.4.1",
        skippedVersion: "0.4.1",
        dismissedVersions: dismissed,
      }),
    ).toBe(false);
    expect(
      shouldAutoOpenUpdateDialog({
        version: "0.4.2",
        skippedVersion: "0.4.1",
        dismissedVersions: dismissed,
      }),
    ).toBe(true);
  });

  it("累计 Tauri Updater 下载进度事件并格式化体积", () => {
    let state = accumulateDownloadProgress(IDLE_UPDATE_PROGRESS, {
      event: "Started",
      data: { contentLength: 10 * 1024 * 1024 },
    });
    expect(state).toEqual({
      phase: "downloading",
      downloadedBytes: 0,
      totalBytes: 10 * 1024 * 1024,
      percent: 0,
    });

    state = accumulateDownloadProgress(state, {
      event: "Progress",
      data: { chunkLength: 4 * 1024 * 1024 },
    });
    expect(state.percent).toBe(40);
    expect(formatUpdateBytes(state.downloadedBytes)).toBe("4.0 MB");

    state = accumulateDownloadProgress(state, { event: "Finished" });
    expect(state.phase).toBe("installing");
    expect(state.percent).toBe(100);
  });

  it("将 Release Markdown 说明解析为结构化标题、列表和段落", () => {
    const blocks = parseReleaseNoteBlocks("### 新特性\n- 支持 **SOCKS5** 代理\n* 修复 `DNS` 缓存\n\n普通说明");
    expect(blocks).toEqual([
      { type: "heading", text: "新特性" },
      { type: "bullet", text: "支持 SOCKS5 代理" },
      { type: "bullet", text: "修复 DNS 缓存" },
      { type: "paragraph", text: "普通说明" },
    ]);
  });
});
