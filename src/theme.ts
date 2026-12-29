import { getCurrentWindow } from "@tauri-apps/api/window";

export type ThemePreference = "system" | "light" | "dark";

const STORAGE_KEY = "dnsblackhole.theme";
const THEME_VALUES: ThemePreference[] = ["system", "light", "dark"];

/** 系统深色媒体查询，按需惰性读取以兼容无 matchMedia 的测试环境。 */
let cachedDarkQuery: MediaQueryList | null | undefined;

function getDarkQuery(): MediaQueryList | null {
  if (cachedDarkQuery !== undefined) {
    return cachedDarkQuery;
  }
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    cachedDarkQuery = window.matchMedia("(prefers-color-scheme: dark)");
  } else {
    cachedDarkQuery = null;
  }
  return cachedDarkQuery;
}

let current: ThemePreference = readStoredPreference();

function readStoredPreference(): ThemePreference {
  if (typeof window === "undefined") {
    return "system";
  }
  try {
    const stored = window.localStorage.getItem(STORAGE_KEY);
    if (stored && (THEME_VALUES as string[]).includes(stored)) {
      return stored as ThemePreference;
    }
  } catch (error) {
    // 隐私模式或站点数据被禁用时读取会抛错，跟随系统即可。
    console.warn("读取主题偏好失败，改为跟随系统", error);
  }
  return "system";
}

export function getThemePreference(): ThemePreference {
  return current;
}

/** 当前实际生效的明暗，供需要按主题取值的地方使用。 */
export function resolvedTheme(): "light" | "dark" {
  if (current !== "system") {
    return current;
  }
  return getDarkQuery()?.matches ? "dark" : "light";
}

/**
 * 应用主题。
 *
 * 跟随系统时不写 `data-theme`，交给 CSS 的 `prefers-color-scheme` 分支处理；
 * 显式选择时写上属性，优先级高于系统偏好。
 */
export function applyTheme(preference: ThemePreference = current): void {
  current = preference;
  if (typeof document !== "undefined") {
    const root = document.documentElement;
    if (preference === "system") {
      root.removeAttribute("data-theme");
    } else {
      root.dataset.theme = preference;
    }
  }
  syncWindowTheme();
}

export function setThemePreference(preference: ThemePreference): void {
  applyTheme(preference);
  if (typeof window !== "undefined") {
    try {
      window.localStorage.setItem(STORAGE_KEY, preference);
    } catch (error) {
      // 存不下也不影响本次会话的显示效果。
      console.warn("保存主题偏好失败", error);
    }
  }
}

let pendingWindowThemeSync: Promise<void> = Promise.resolve();

/**
 * 同步 Tauri 窗口主题，让标题栏、右键菜单和滚动条跟随应用配色。
 * 传 null 表示交还给系统。仅在真实 Tauri 桌面环境中调用，避免浏览器模式刷警告。
 */
function syncWindowTheme(): void {
  if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
    pendingWindowThemeSync = Promise.resolve();
    return;
  }
  const target = current === "system" ? null : current;
  try {
    pendingWindowThemeSync = getCurrentWindow()
      .setTheme(target)
      .then(() => undefined)
      .catch((error: unknown) => {
        console.warn("同步窗口主题失败", error);
      });
  } catch (error) {
    console.warn("同步窗口主题失败", error);
    pendingWindowThemeSync = Promise.resolve();
  }
}

/**
 * 等待最近一次原生窗口主题同步完成（带短超时兜底），
 * 供首帧 `ui-ready` 握手在首次显示主窗口前调用，避免深色模式标题栏闪白。
 */
export function whenWindowThemeSynced(timeoutMs = 150): Promise<void> {
  if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
    return Promise.resolve();
  }
  const syncTask = pendingWindowThemeSync;
  if (timeoutMs <= 0) {
    return syncTask;
  }
  return new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      window.clearTimeout(timer);
      resolve();
    };
    const timer = window.setTimeout(finish, timeoutMs);
    void syncTask.finally(finish);
  });
}

/** 跟随系统时，系统配色变化要立刻反映到窗口主题上。 */
export function watchSystemTheme(onChange?: () => void): () => void {
  const query = getDarkQuery();
  if (!query) {
    return () => {};
  }
  const handler = () => {
    if (current !== "system") {
      return;
    }
    syncWindowTheme();
    onChange?.();
  };
  query.addEventListener("change", handler);
  return () => query.removeEventListener("change", handler);
}
