import {
  Activity,
  Download,
  Eraser,
  FileSearch,
  Filter,
  LayoutDashboard,
  Moon,
  Pause,
  Play,
  RefreshCw,
  Search,
  Server,
  Settings,
  ShieldCheck,
  Sun,
  Users,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useI18n } from "../i18n";
import { useApp } from "../store/AppContext";

type CommandAction = {
  id: string;
  label: string;
  hint: string;
  keywords: string;
  icon: typeof Search;
  run: () => void;
};

export function CommandPalette() {
  const { t } = useI18n();
  const {
    commandPaletteOpen,
    setCommandPaletteOpen,
    navigate,
    openDiagnosticsFor,
    status,
    health,
    canControlRuntime,
    themePreference,
    changeTheme,
    handlePauseProtection,
    handleResumeProtection,
    handleClearDnsCache,
    refreshAll,
    isDesktop,
    checkForAppUpdate,
  } = useApp();

  const [query, setQuery] = useState("");
  const [selectedIndex, setSelectedIndex] = useState(0);

  useEffect(() => {
    if (commandPaletteOpen) {
      setQuery("");
      setSelectedIndex(0);
    }
  }, [commandPaletteOpen]);

  const isRunning = health?.dns_running ?? status?.running ?? false;
  const isPaused = health?.protection_paused ?? status?.protection_paused ?? false;

  const actions = useMemo<CommandAction[]>(() => {
    const trimmed = query.trim();
    const list: CommandAction[] = [];

    // 输入像域名时优先提供直达诊断
    if (trimmed && /^[a-z0-9_.-]+\.[a-z]{2,}$/i.test(trimmed)) {
      list.push({
        id: "diagnose-input",
        label: t("诊断域名：{p0}", { p0: trimmed }),
        hint: t("DNS 诊断"),
        keywords: trimmed,
        icon: Activity,
        run: () => openDiagnosticsFor(trimmed, "A"),
      });
    }

    list.push(
      { id: "nav-overview", label: t("前往概览"), hint: t("页面"), keywords: "overview dashboard traffic 概览 仪表盘 流量", icon: LayoutDashboard, run: () => navigate("overview") },
      { id: "nav-logs", label: t("前往查询日志"), hint: t("页面"), keywords: "logs query 查询 日志", icon: FileSearch, run: () => navigate("logs") },
      { id: "nav-clients", label: t("前往客户端与策略"), hint: t("页面"), keywords: "clients policy family 客户端 策略 家庭", icon: Users, run: () => navigate("clients") },
      { id: "nav-filtering", label: t("前往过滤与重写"), hint: t("页面"), keywords: "filter blocklist rule rewrite 黑名单 规则 重写", icon: Filter, run: () => navigate("filtering") },
      { id: "nav-dns", label: t("前往 DNS 引擎"), hint: t("页面"), keywords: "dns upstream cache doh dot doq 上游 缓存", icon: Server, run: () => navigate("dns") },
      { id: "nav-diag", label: t("前往诊断与安全"), hint: t("页面"), keywords: "diagnostics security 诊断 安全 事件", icon: ShieldCheck, run: () => navigate("diagnostics") },
      { id: "nav-settings", label: t("前往设置与关于"), hint: t("页面"), keywords: "settings about system dns service 设置 关于 服务", icon: Settings, run: () => navigate("settings") },
      { id: "act-refresh", label: t("立即刷新全部状态与统计"), hint: t("操作"), keywords: "refresh reload 刷新", icon: RefreshCw, run: () => void refreshAll(true) },
    );

    if (canControlRuntime) {
      list.push({
        id: "act-cache",
        label: t("清除 DNS 内存缓存"),
        hint: t("操作"),
        keywords: "cache clear 缓存",
        icon: Eraser,
        run: () => void handleClearDnsCache(),
      });
    }

    if (canControlRuntime && isRunning && !isPaused) {
      list.push(
        { id: "act-pause-5", label: t("暂停过滤 5 分钟"), hint: t("保护"), keywords: "pause 暂停", icon: Pause, run: () => void handlePauseProtection(300) },
        { id: "act-pause-30", label: t("暂停过滤 30 分钟"), hint: t("保护"), keywords: "pause 暂停", icon: Pause, run: () => void handlePauseProtection(1800) },
      );
    } else if (canControlRuntime && isRunning && isPaused) {
      list.push({
        id: "act-resume",
        label: t("立即恢复过滤"),
        hint: t("保护"),
        keywords: "resume 恢复",
        icon: Play,
        run: () => void handleResumeProtection(),
      });
    }

    if (isDesktop) {
      list.push({
        id: "act-check-update",
        label: t("检查软件更新"),
        hint: t("更新"),
        keywords: "update check version release 更新 检查 新版本",
        icon: Download,
        run: () => void checkForAppUpdate("manual"),
      });
    }

    list.push({
      id: "act-theme",
      label: themePreference === "dark" ? t("切换到浅色主题") : t("切换到深色主题"),
      hint: t("外观"),
      keywords: "theme dark light 主题 浅色 深色",
      icon: themePreference === "dark" ? Sun : Moon,
      run: () => changeTheme(themePreference === "dark" ? "light" : "dark"),
    });

    if (!trimmed) {
      return list;
    }
    const lower = trimmed.toLowerCase();
    return list.filter(
      (item) =>
        item.label.toLowerCase().includes(lower) ||
        item.keywords.toLowerCase().includes(lower) ||
        item.hint.toLowerCase().includes(lower),
    );
  }, [
    canControlRuntime,
    changeTheme,
    checkForAppUpdate,
    handleClearDnsCache,
    handlePauseProtection,
    handleResumeProtection,
    isDesktop,
    isPaused,
    isRunning,
    navigate,
    openDiagnosticsFor,
    query,
    refreshAll,
    t,
    themePreference,
  ]);

  if (!commandPaletteOpen) {
    return null;
  }

  const execute = (action: CommandAction | undefined) => {
    if (!action) return;
    setCommandPaletteOpen(false);
    action.run();
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-label={t("快捷命令面板")}
      onClick={(event) => {
        if (event.target === event.currentTarget) {
          setCommandPaletteOpen(false);
        }
      }}
    >
      <div className="cmdk-panel">
        <div className="cmdk-input-row">
          <Search size={16} strokeWidth={1.8} style={{ color: "var(--text-muted)" }} />
          <input
            className="cmdk-input"
            type="text"
            autoFocus
            value={query}
            placeholder={t("输入页面名称、快捷动作或域名（直接诊断）…")}
            onChange={(event) => {
              setQuery(event.target.value);
              setSelectedIndex(0);
            }}
            onKeyDown={(event) => {
              if (event.key === "Escape") {
                setCommandPaletteOpen(false);
              } else if (event.key === "ArrowDown") {
                event.preventDefault();
                setSelectedIndex((prev) => (actions.length ? (prev + 1) % actions.length : 0));
              } else if (event.key === "ArrowUp") {
                event.preventDefault();
                setSelectedIndex((prev) => (actions.length ? (prev - 1 + actions.length) % actions.length : 0));
              } else if (event.key === "Enter") {
                event.preventDefault();
                execute(actions[selectedIndex]);
              }
            }}
          />
          <kbd style={{ fontSize: 11, color: "var(--text-muted)" }}>ESC</kbd>
        </div>

        <div className="cmdk-list" role="listbox">
          {actions.length === 0 ? (
            <div className="empty-state" style={{ padding: "24px 16px" }}>
              <span>{t("没有匹配的命令，试试输入页面名称或完整域名")}</span>
            </div>
          ) : (
            actions.map((action, index) => {
              const Icon = action.icon;
              return (
                <button
                  key={action.id}
                  type="button"
                  role="option"
                  aria-selected={index === selectedIndex}
                  className={`cmdk-item${index === selectedIndex ? " active" : ""}`}
                  onMouseEnter={() => setSelectedIndex(index)}
                  onClick={() => execute(action)}
                >
                  <span className="cmdk-item-left">
                    <Icon size={15} strokeWidth={1.8} />
                    <span>{action.label}</span>
                  </span>
                  <span className="cmdk-item-hint">{action.hint}</span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
