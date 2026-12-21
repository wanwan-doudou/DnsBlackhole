import type { DownloadEvent } from "@tauri-apps/plugin-updater";

export const RELEASES_URL = "https://github.com/wanwan-doudou/DnsBlackhole/releases";

/** 桌面端启动后延迟检查，避开首屏加载与后台服务健康探测高峰。 */
export const AUTO_UPDATE_STARTUP_DELAY_MS = 3_000;
/** 自动检查节流间隔（6 小时），避免频繁开关或唤醒窗口重复请求 GitHub。 */
export const AUTO_UPDATE_CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000;
/** 窗口保持可见时的轻量巡检周期（30 分钟），到期才发起网络请求。 */
export const AUTO_UPDATE_POLL_TICK_MS = 30 * 60 * 1000;
export const UPDATE_CHECK_TIMEOUT_MS = 20_000;

const AUTO_CHECK_KEY = "dnsblackhole.update.autoCheck";
const SKIPPED_VERSION_KEY = "dnsblackhole.update.skippedVersion";
const LAST_CHECKED_AT_KEY = "dnsblackhole.update.lastCheckedAt";

export type AppUpdateHandle = {
  version: string;
  currentVersion?: string;
  date?: string;
  body?: string;
  downloadAndInstall: (onEvent?: (event: DownloadEvent) => void) => Promise<void>;
  close: () => Promise<void>;
};

export type UpdateDownloadProgress = {
  phase: "idle" | "downloading" | "installing";
  downloadedBytes: number;
  totalBytes: number | null;
  percent: number | null;
};

export const IDLE_UPDATE_PROGRESS: UpdateDownloadProgress = {
  phase: "idle",
  downloadedBytes: 0,
  totalBytes: null,
  percent: null,
};

export type UpdateNoteBlock =
  | { type: "heading"; text: string }
  | { type: "bullet"; text: string }
  | { type: "paragraph"; text: string };

export function getAutoCheckUpdatePreference(): boolean {
  try {
    const raw = window.localStorage.getItem(AUTO_CHECK_KEY);
    if (raw === "false" || raw === "0") {
      return false;
    }
    return true;
  } catch {
    return true;
  }
}

export function setAutoCheckUpdatePreference(enabled: boolean): void {
  try {
    window.localStorage.setItem(AUTO_CHECK_KEY, enabled ? "true" : "false");
  } catch {
    // 隐私模式或只读存储下忽略持久化失败
  }
}

export function getSkippedUpdateVersion(): string | null {
  try {
    const raw = window.localStorage.getItem(SKIPPED_VERSION_KEY)?.trim();
    return raw ? raw : null;
  } catch {
    return null;
  }
}

export function setSkippedUpdateVersion(version: string | null): void {
  try {
    if (version && version.trim()) {
      window.localStorage.setItem(SKIPPED_VERSION_KEY, version.trim());
    } else {
      window.localStorage.removeItem(SKIPPED_VERSION_KEY);
    }
  } catch {
    // 忽略存储不可用错误
  }
}

export function getLastUpdateCheckAt(): number {
  try {
    const raw = window.localStorage.getItem(LAST_CHECKED_AT_KEY);
    if (!raw) return 0;
    const parsed = Number(raw);
    return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
  } catch {
    return 0;
  }
}

export function setLastUpdateCheckAt(timestampMs: number): void {
  try {
    window.localStorage.setItem(LAST_CHECKED_AT_KEY, String(Math.max(0, Math.floor(timestampMs))));
  } catch {
    // 忽略存储不可用错误
  }
}

export function shouldRunAutoUpdateCheck(options: {
  isDesktop: boolean;
  isPreview: boolean;
  isDev: boolean;
  autoCheckEnabled: boolean;
  lastCheckedAt: number;
  now?: number;
}): boolean {
  if (!options.isDesktop || options.isPreview || options.isDev || !options.autoCheckEnabled) {
    return false;
  }
  const now = options.now ?? Date.now();
  if (options.lastCheckedAt <= 0 || now < options.lastCheckedAt) {
    return true;
  }
  return now - options.lastCheckedAt >= AUTO_UPDATE_CHECK_INTERVAL_MS;
}

export function shouldAutoOpenUpdateDialog(options: {
  version: string;
  skippedVersion: string | null;
  dismissedVersions: ReadonlySet<string>;
}): boolean {
  const version = options.version.trim();
  if (!version) return false;
  if (options.skippedVersion === version) return false;
  if (options.dismissedVersions.has(version)) return false;
  return true;
}

export function accumulateDownloadProgress(
  prev: UpdateDownloadProgress,
  event: DownloadEvent,
): UpdateDownloadProgress {
  if (event.event === "Started") {
    const total =
      typeof event.data.contentLength === "number" && event.data.contentLength > 0
        ? event.data.contentLength
        : null;
    return {
      phase: "downloading",
      downloadedBytes: 0,
      totalBytes: total,
      percent: total ? 0 : null,
    };
  }
  if (event.event === "Progress") {
    const downloadedBytes = prev.downloadedBytes + Math.max(0, event.data.chunkLength);
    const totalBytes = prev.totalBytes;
    const percent =
      totalBytes && totalBytes > 0
        ? Math.min(100, Math.round((downloadedBytes / totalBytes) * 100))
        : null;
    return {
      phase: "downloading",
      downloadedBytes,
      totalBytes,
      percent,
    };
  }
  return {
    phase: "installing",
    downloadedBytes: prev.totalBytes ?? prev.downloadedBytes,
    totalBytes: prev.totalBytes,
    percent: 100,
  };
}

export function formatUpdateBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) {
    return "0 B";
  }
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${Math.round(bytes / 1024)} KB`;
  }
  return `${Math.round(bytes)} B`;
}

/** 轻量排版 GitHub Release 更新说明，支持标题与无序列表，不引入额外 Markdown 依赖。 */
export function parseReleaseNoteBlocks(raw: string): UpdateNoteBlock[] {
  const blocks: UpdateNoteBlock[] = [];
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const headingMatch = /^#{1,4}\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      blocks.push({ type: "heading", text: stripInlineMarkdown(headingMatch[1]) });
      continue;
    }
    const bulletMatch = /^[-*•]\s+(.+)$/.exec(trimmed);
    if (bulletMatch) {
      blocks.push({ type: "bullet", text: stripInlineMarkdown(bulletMatch[1]) });
      continue;
    }
    blocks.push({ type: "paragraph", text: stripInlineMarkdown(trimmed) });
  }
  return blocks;
}

function stripInlineMarkdown(text: string): string {
  return text
    .replace(/\*\*(.+?)\*\*/g, "$1")
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\[([^\]]+)\]\((https?:\/\/[^)]+)\)/g, "$1");
}

export function isPreviewUpdateDemoEnabled(): boolean {
  if (typeof window === "undefined") return false;
  return new URLSearchParams(window.location.search).get("previewUpdate") === "1";
}

export function createPreviewUpdateHandle(currentVersion: string): AppUpdateHandle {
  return {
    version: "0.4.0",
    currentVersion,
    date: "2026-12-21T02:00:00Z",
    body: [
      "### 新增功能",
      "- 启动与常驻期间支持自动静默检查新版本并弹窗提醒",
      "- 远程订阅清单支持 `SOCKS5/SOCKS5H` 代理与系统代理不可达自动回退直连",
      "### 性能优化",
      "- 紧凑规则索引大幅降低百万级过滤规则内存占用",
      "- DNS 共享工作队列消除慢上游导致的队头阻塞",
    ].join("\n"),
    async downloadAndInstall(onEvent) {
      const total = 18 * 1024 * 1024;
      onEvent?.({ event: "Started", data: { contentLength: total } });
      for (let i = 0; i < 4; i += 1) {
        await new Promise((resolve) => window.setTimeout(resolve, 60));
        onEvent?.({ event: "Progress", data: { chunkLength: total / 4 } });
      }
      onEvent?.({ event: "Finished" });
    },
    async close() {},
  };
}
