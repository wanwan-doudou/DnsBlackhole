import {
  Activity,
  CheckCircle2,
  Copy,
  Database,
  Filter,
  Globe,
  HardDrive,
  Network,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  TriangleAlert,
  Wrench,
} from "lucide-react";
import { useMemo, useState } from "react";
import {
  installMacosService,
  installWindowsService,
  openMacosServiceSettings,
  takeOverMacosSystemDns,
  takeOverWindowsSystemDns,
} from "../api";
import { blocklistSourceLabel } from "../blocklist-source";
import { buildTrafficSeries, type TrafficField } from "../charts";
import { CustomSelect } from "../components/CustomSelect";
import { SparklineChart } from "../components/SparklineChart";
import { StatusBadge } from "../components/StatusBadge";
import { formatBytes, formatCount, formatElapsedMs, formatRate } from "../format";
import { useI18n } from "../i18n";
import { resolveEffectiveStatsWindow, useApp } from "../store/AppContext";

function topEntries(record: Record<string, number> | undefined, limit = 8): Array<[string, number]> {
  if (!record) return [];
  return Object.entries(record)
    .filter(([, count]) => count > 0)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit);
}

export function OverviewView() {
  const { t } = useI18n();
  const {
    isDesktop,
    platform,
    initialLoading,
    savedConfig,
    status,
    statusStatsHours,
    statusStatsMode,
    statusActualWindowHours,
    statusStatsLoading,
    statusStatsError,
    health,
    systemDnsUpdatedBatch,
    lastValidHealthSystemDns,
    effectiveService,
    windowsSystemDns,
    macosSystemDns,
    linuxSystemDns,
    applyWindowsSystemDnsStatus,
    applyMacosSystemDnsStatus,
    takeOverLinuxSystemDnsAction,
    restoreLinuxSystemDnsAction,
    statisticsHours,
    setStatisticsHours,
    getSessionGeneration,
    busyAction,
    configMutationBusy,
    runtimeStatusUnknown,
    refreshAll,
    refreshPlatformAndHealth,
    refreshStatusOnly,
    confirmAction,
    handleStartDns,
    handleResumeProtection,
    navigate,
    openQueryLogsFor,
    pushToast,
    setSystemDnsFallbackOpen,
    clientNameMap,
  } = useApp();

  const [trendMode, setTrendMode] = useState<TrafficField>("queries");
  const [refreshing, setRefreshing] = useState(false);
  const [stepBusy, setStepBusy] = useState<string | null>(null);

  // 仅当统计来源模式（持久化聚合 vs 运行期计数）、所选窗口与当前保留期对应的有效聚合窗口全部一致且无聚合错误时展示数值，
  // 避免迟到配置、关闭再开启统计聚合或缩短保留期后错显旧窗口或假 0。
  const statisticsEnabled = savedConfig
    ? savedConfig.statistics_enabled
    : statusStatsMode !== "runtime";
  const configuredRetentionHours = savedConfig?.statistics_retention_hours ?? 720;
  const expectedStatsMode = statisticsEnabled ? "persisted" : "runtime";
  const expectedEffectiveWindow = resolveEffectiveStatsWindow(
    statisticsHours,
    savedConfig?.statistics_retention_hours,
  );
  const actualWindowMatches =
    expectedStatsMode === "runtime" ||
    statusActualWindowHours === null ||
    expectedEffectiveWindow === null ||
    statusActualWindowHours === expectedEffectiveWindow;
  const statsMatchesWindow =
    status !== null &&
    statusStatsMode === expectedStatsMode &&
    (expectedStatsMode === "runtime" || statusStatsHours === statisticsHours) &&
    actualWindowMatches;
  const stats = statsMatchesWindow ? status.stats : undefined;
  const statsFailedForWindow = !statusStatsLoading && statusStatsError !== null;
  const clampedRetentionHours =
    statisticsEnabled &&
    statsMatchesWindow &&
    statusActualWindowHours !== null &&
    statisticsHours !== undefined &&
    statisticsHours > 0 &&
    statusActualWindowHours > 0 &&
    statusActualWindowHours < statisticsHours
      ? statusActualWindowHours
      : null;
  const effectiveHours = statusActualWindowHours ?? statisticsHours ?? configuredRetentionHours;

  const selectedRangeValue = statisticsHours === undefined ? "configured" : String(statisticsHours);

  const rangeOptions = useMemo(() => {
    const allOptions = [
      { value: "configured", label: t("按保留设置"), hours: null as number | null },
      { value: "24", label: t("最近 24 小时"), hours: 24 },
      { value: "168", label: t("最近 7 天"), hours: 168 },
      { value: "720", label: t("最近 30 天"), hours: 720 },
      { value: "0", label: t("全部历史"), hours: 0 },
    ];
    return allOptions
      .filter((opt) => {
        if (opt.hours === null || opt.value === selectedRangeValue) return true;
        if (configuredRetentionHours === 0) return true;
        return opt.hours > 0 && opt.hours <= configuredRetentionHours;
      })
      .map(({ value, label }) => ({ value, label }));
  }, [configuredRetentionHours, selectedRangeValue, t]);

  const filterNames = useMemo(
    () => new Map((savedConfig?.filters ?? []).map((item) => [item.id, item.name])),
    [savedConfig?.filters],
  );

  const series = useMemo(
    () => buildTrafficSeries(stats?.traffic, trendMode, effectiveHours),
    [stats?.traffic, trendMode, effectiveHours],
  );

  const queryTotal = stats?.queries ?? 0;
  const blockedTotal = stats?.blocked ?? 0;
  const cacheHits = stats?.cache_hits ?? 0;
  const cacheMisses = stats?.cache_misses ?? 0;
  const cacheRate = cacheHits + cacheMisses > 0 ? formatRate(cacheHits, cacheHits + cacheMisses) : "0%";
  const totals = stats?.traffic_totals;
  const clientBytes = (totals?.client_bytes_in ?? 0) + (totals?.client_bytes_out ?? 0);
  const upstreamBytes = (totals?.upstream_bytes_in ?? 0) + (totals?.upstream_bytes_out ?? 0);
  const savedBytes = totals?.cache_saved_bytes ?? 0;
  const totalBytes = clientBytes + upstreamBytes;

  const topDomains = useMemo(() => topEntries(stats?.query_domains, 8), [stats?.query_domains]);
  const topBlockedDomains = useMemo(() => topEntries(stats?.blocked_domains, 8), [stats?.blocked_domains]);
  const topBlocklists = useMemo(() => topEntries(stats?.blocklist_hits, 8), [stats?.blocklist_hits]);
  const topClientTraffic = useMemo(() => topEntries(stats?.client_traffic, 6), [stats?.client_traffic]);
  const topDomainTraffic = useMemo(() => topEntries(stats?.domain_traffic, 6), [stats?.domain_traffic]);
  const topUpstreams = stats?.upstream_requests ?? [];
  const upstreamLatencies = stats?.upstream_avg_latency ?? [];

  const avgUpstreamLatency = useMemo(() => {
    if (upstreamLatencies.length === 0) return null;
    const sum = upstreamLatencies.reduce((acc, item) => acc + item.avg_ms, 0);
    return sum / upstreamLatencies.length;
  }, [upstreamLatencies]);

  // 守护闭环四步状态推导（消费 AppContext 统一派生的双向有效服务状态，与侧栏及设置页保持完全一致）
  const os = platform?.os ?? null;
  const serviceKnownUnavailable = isDesktop && effectiveService.known && effectiveService.unavailable;
  const serviceStep = (() => {
    if (!platform) {
      return {
        tone: "neutral" as const,
        label: t("读取中"),
        detail: t("正在识别运行平台与后台服务状态…"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    if (!isDesktop) {
      return {
        tone: "ok" as const,
        label: t("服务在线"),
        detail: t("当前通过 Web 管理服务连接 DNS 核心"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    if (os === "windows") {
      if (!effectiveService.known) {
        return {
          tone: "neutral" as const,
          label: t("读取中"),
          detail: t("正在检查 Windows 后台服务状态…"),
          actionLabel: null as string | null,
          onAction: null as (() => Promise<void>) | null,
        };
      }
      if (!effectiveService.installed) {
        return {
          tone: "warn" as const,
          label: t("未安装"),
          detail: t("安装 Windows 系统服务后可在后台独立守护 53 端口"),
          actionLabel: t("安装服务"),
          onAction: async () => {
            await installWindowsService();
            await refreshAll(true);
            pushToast(t("Windows DNS 后台服务已安装"), "success");
          },
        };
      }
      if (effectiveService.needsRepair || !effectiveService.ready) {
        return {
          tone: "error" as const,
          label: t("需修复"),
          detail: effectiveService.diagnostic || t("后台服务版本或管道状态异常"),
          actionLabel: t("修复服务"),
          onAction: async () => {
            await installWindowsService();
            await refreshAll(true);
            pushToast(t("Windows DNS 后台服务已修复"), "success");
          },
        };
      }
      return {
        tone: "ok" as const,
        label: t("运行正常"),
        detail: t("Windows 系统服务 v{p0} 已就绪", {
          p0: effectiveService.serviceVersion ?? effectiveService.expectedVersion,
        }),
        actionLabel: null,
        onAction: null,
      };
    }
    if (os === "macos") {
      if (!effectiveService.known) {
        return {
          tone: "neutral" as const,
          label: t("读取中"),
          detail: t("正在检查 macOS 后台服务状态…"),
          actionLabel: null as string | null,
          onAction: null as (() => Promise<void>) | null,
        };
      }
      if (effectiveService.requiresApproval) {
        return {
          tone: "warn" as const,
          label: t("等待批准"),
          detail: t("请在系统设置 → 通用 → 登录项与扩展中批准 DnsBlackhole"),
          actionLabel: t("打开系统设置"),
          onAction: async () => {
            await openMacosServiceSettings();
          },
        };
      }
      if (!effectiveService.ready || effectiveService.needsRepair) {
        return {
          tone: "warn" as const,
          label: effectiveService.needsRepair ? t("需修复") : t("未安装"),
          detail: effectiveService.blockedByLaunchd
            ? t("系统拒绝执行新版后台服务（升级后启动约束失效），修复会重新注册并需要在系统设置中重新授权")
            : t("注册 macOS LaunchDaemon 后可在后台监听 53 端口"),
          actionLabel: t("安装或修复"),
          onAction: async () => {
            const status = await installMacosService(Boolean(effectiveService.needsRepair));
            await refreshAll(true);
            if (status.approvalReset || status.requiresApproval) {
              pushToast(t("后台服务已重新注册，请在“登录项与扩展”中重新授权 DnsBlackhole"), "warning");
              await openMacosServiceSettings();
            } else {
              pushToast(t("已提交 macOS 后台服务注册"), "success");
            }
          },
        };
      }
      return {
        tone: "ok" as const,
        label: t("运行正常"),
        detail: t("macOS LaunchDaemon v{p0} 已就绪", {
          p0: effectiveService.serviceVersion ?? effectiveService.expectedVersion,
        }),
        actionLabel: null,
        onAction: null,
      };
    }
    return {
      tone: effectiveService.unavailable ? ("error" as const) : ("ok" as const),
      label: effectiveService.unavailable ? t("未连接") : t("运行正常"),
      detail: t("后台守护进程已就绪"),
      actionLabel: null,
      onAction: null,
    };
  })();

  const dnsRunning = health?.dns_running ?? status?.running ?? false;
  const runtimeUnavailableStep = runtimeStatusUnknown && !initialLoading && !statusStatsLoading
    ? {
        tone: "neutral" as const,
        label: t("状态未知"),
        detail: t("未能读取 DNS 运行状态，请稍后刷新重试"),
        actionLabel: null,
        onAction: null,
      }
    : null;
  const engineStep = (() => {
    if (serviceKnownUnavailable) {
      return {
        tone: "neutral" as const,
        label: t("等待服务就绪"),
        detail: t("请先完成后台服务的安装、修复或授权，随后即可启动 DNS 解析"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    if (runtimeUnavailableStep) return runtimeUnavailableStep;
    if (runtimeStatusUnknown) {
      return {
        tone: "neutral" as const,
        label: t("读取中"),
        detail: t("正在读取 DNS 核心状态…"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    if (dnsRunning) {
      return {
        tone: "ok" as const,
        label: t("解析中"),
        detail: t("监听 {p0}", { p0: health?.listen_addr || status?.listen_addr || "-" }),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    return {
      tone: "error" as const,
      label: t("已停止"),
      detail: health?.last_error || status?.error || t("DNS 核心尚未启动，当前不会处理解析请求"),
      actionLabel: t("启动 DNS"),
      onAction: handleStartDns,
    };
  })();

  const handleRestoreLinuxSystemDns = async () => {
    const sessionGen = getSessionGeneration();
    const ok = await confirmAction({
      title: t("恢复系统 DNS"),
      message: t("将还原接管前备份的 /etc/resolv.conf 与 systemd-resolved 配置，并停止 53 端口接管。是否继续？"),
      confirmLabel: t("确认恢复"),
    });
    if (!ok || sessionGen !== getSessionGeneration()) return;
    const result = await restoreLinuxSystemDnsAction();
    if (!result || sessionGen !== getSessionGeneration()) return;
    if (result.pending || result.conflict) {
      pushToast(result.message || t("系统 DNS 恢复存在待确认项，请查看状态说明"), "warning");
    } else {
      pushToast(t("已恢复 Linux 系统 DNS"), "success");
    }
  };

  const systemDnsStep = (() => {
    const hasOsDnsStatus =
      os === "windows"
        ? windowsSystemDns !== null
        : os === "macos"
          ? macosSystemDns !== null
          : linuxSystemDns !== null;
    if (serviceKnownUnavailable) {
      return {
        tone: "neutral" as const,
        label: t("等待服务就绪"),
        detail: t("后台服务就绪后即可检测并接管本机系统 DNS"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }

    // 仅使用最近一次有效观测到系统 DNS 的健康快照参与新鲜度比较，避免后续探测失败冲掉已确认的待恢复态。
    const validHealthDns = lastValidHealthSystemDns;
    const healthSystemDnsValid = validHealthDns !== null;

    if (!platform || (!hasOsDnsStatus && !healthSystemDnsValid && (initialLoading || statusStatsLoading))) {
      return {
        tone: "neutral" as const,
        label: t("读取中"),
        detail: t("正在检查本机系统 DNS 状态…"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }

    if (!hasOsDnsStatus && !healthSystemDnsValid) {
      return {
        tone: "neutral" as const,
        label: t("待连接"),
        detail: t("暂时无法读取本机系统 DNS 状态，请先确认后台服务已运行"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }

    // 当更新一轮的有效健康观测已到达而独立系统 DNS 探测暂未更新时，以更新鲜的健康观测为准。
    const preferHealth =
      validHealthDns !== null && (!hasOsDnsStatus || validHealthDns.batch > systemDnsUpdatedBatch);

    const osInEffect =
      os === "windows"
        ? windowsSystemDns?.inEffect
        : os === "macos"
          ? macosSystemDns?.inEffect
          : linuxSystemDns?.effective;
    const inEffect = preferHealth
      ? validHealthDns.inEffect
      : (osInEffect ?? (validHealthDns ? validHealthDns.inEffect : false));
    const windowsConflictFromAdapters = windowsSystemDns
      ? windowsSystemDns.activeAdapters.some(
          (adapter) =>
            (adapter.backedUp && !adapter.inEffect) || (!adapter.backedUp && adapter.usesLocalDns),
        )
      : null;
    const conflict = preferHealth
      ? validHealthDns.conflict
      : os === "macos"
        ? (macosSystemDns?.conflict ?? (validHealthDns ? validHealthDns.conflict : false))
        : os === "linux"
          ? (linuxSystemDns?.conflict ?? (validHealthDns ? validHealthDns.conflict : false))
          : (windowsConflictFromAdapters ?? (validHealthDns ? validHealthDns.conflict : false));
    const recoveryPending =
      preferHealth || !hasOsDnsStatus
        ? Boolean(validHealthDns?.pending)
        : os === "macos"
          ? Boolean(macosSystemDns?.recoveryPending || (macosSystemDns?.managed && !macosSystemDns?.inEffect))
          : os === "linux"
            ? Boolean(linuxSystemDns?.pending || (linuxSystemDns?.desired && !linuxSystemDns?.effective))
            : Boolean(windowsSystemDns?.managed && !windowsSystemDns?.inEffect);
    const hasTransaction = inEffect || conflict || recoveryPending;
    const supported = preferHealth
      ? validHealthDns.supported
      : os === "linux"
        ? (linuxSystemDns?.supported ?? (validHealthDns ? validHealthDns.supported : false))
        : os === "macos"
          ? (macosSystemDns?.supported ?? (validHealthDns ? validHealthDns.supported : true))
          : (validHealthDns ? validHealthDns.supported : true);

    const openRestoreAction =
      os === "linux"
        ? handleRestoreLinuxSystemDns
        : async () => setSystemDnsFallbackOpen(true);

    if (conflict) {
      return {
        tone: "warn" as const,
        label: t("检测到外部变更"),
        detail:
          (!preferHealth
            ? os === "macos"
              ? macosSystemDns?.message
              : os === "linux"
                ? linuxSystemDns?.message
                : ""
            : "") || t("系统 DNS 配置已被其它程序改动，建议检查并重新接管或恢复"),
        actionLabel: t("处理系统 DNS"),
        onAction: openRestoreAction,
      };
    }
    if (recoveryPending) {
      return {
        tone: "warn" as const,
        label: t("待恢复接管"),
        detail:
          (!preferHealth
            ? os === "macos"
              ? macosSystemDns?.message
              : os === "linux"
                ? linuxSystemDns?.message
                : ""
            : "") || t("检测到未完成或部分生效的系统 DNS 接管记录，请恢复或重新接管"),
        actionLabel: t("恢复 DNS"),
        onAction: openRestoreAction,
      };
    }
    if (!supported && !hasTransaction) {
      return {
        tone: "neutral" as const,
        label: t("手动配置"),
        detail: t("容器环境下请让路由器或终端将 DNS 指向本机地址"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    if (inEffect) {
      const adapterSummary =
        os === "windows"
          ? osInEffect
            ? windowsSystemDns?.adapters.join("、")
            : ""
          : os === "macos"
            ? osInEffect
              ? macosSystemDns?.services.join("、")
              : ""
            : "127.0.0.1";
      return {
        tone: "ok" as const,
        label: t("已接管"),
        detail: adapterSummary
          ? t("已接管：{p0}", { p0: adapterSummary })
          : t("本机 DNS 流量已接入 DnsBlackhole"),
        actionLabel: t("恢复 DNS"),
        onAction: openRestoreAction,
      };
    }
    return {
      tone: "warn" as const,
      label: t("未接管"),
      detail: t("一键将本机网卡 DNS 指向 DnsBlackhole（自动备份原设置）"),
      actionLabel: t("一键接管 DNS"),
      onAction: async () => {
        const sessionGen = getSessionGeneration();
        if (os === "windows") {
          const next = await takeOverWindowsSystemDns();
          if (sessionGen !== getSessionGeneration()) return;
          applyWindowsSystemDnsStatus(next);
          await refreshPlatformAndHealth(false);
        } else if (os === "macos") {
          const next = await takeOverMacosSystemDns();
          if (sessionGen !== getSessionGeneration()) return;
          applyMacosSystemDnsStatus(next);
          await refreshPlatformAndHealth(false);
        } else {
          const next = await takeOverLinuxSystemDnsAction();
          if (!next) return;
        }
        if (sessionGen !== getSessionGeneration()) return;
        pushToast(t("已成功接管本机系统 DNS"), "success");
      },
    };
  })();

  const protectionPaused = health?.protection_paused ?? status?.protection_paused ?? false;
  const filtersEnabled = health?.filters_enabled ?? savedConfig?.use_filters ?? true;
  const filterStep = (() => {
    if (serviceKnownUnavailable) {
      return {
        tone: "neutral" as const,
        label: t("等待服务就绪"),
        detail: t("后台服务就绪后将自动加载过滤规则保护"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    if (runtimeUnavailableStep) return runtimeUnavailableStep;
    if (runtimeStatusUnknown) {
      return {
        tone: "neutral" as const,
        label: t("读取中"),
        detail: t("正在读取过滤规则状态…"),
        actionLabel: null as string | null,
        onAction: null as (() => Promise<void>) | null,
      };
    }
    if (protectionPaused) {
      return {
        tone: "warn" as const,
        label: t("已暂停"),
        detail: t("所有域名暂时放行，点击可立即恢复过滤"),
        actionLabel: t("恢复过滤"),
        onAction: handleResumeProtection,
      };
    }
    if (!filtersEnabled) {
      return {
        tone: "warn" as const,
        label: t("已关闭"),
        detail: t("过滤开关未开启，当前仅作为纯 DNS 转发器运行"),
        actionLabel: t("前往开启"),
        onAction: async () => navigate("settings"),
      };
    }
    const blockRules = health?.active_block_rules ?? status?.summary.block_rules ?? 0;
    const allowRules = health?.active_allow_rules ?? status?.summary.allow_rules ?? 0;
    if (blockRules === 0) {
      return {
        tone: "warn" as const,
        label: t("待更新清单"),
        detail: t("尚未加载拦截规则，建议前往更新远程黑名单"),
        actionLabel: t("管理清单"),
        onAction: async () => navigate("filtering", { filteringTab: "blocklists" }),
      };
    }
    return {
      tone: "ok" as const,
      label: t("保护中"),
      detail: t("{p0} 条拦截规则 · {p1} 条放行规则", {
        p0: formatCount(blockRules),
        p1: formatCount(allowRules),
      }),
      actionLabel: null,
      onAction: null,
    };
  })();

  const runStepAction = async (key: string, action: (() => Promise<void>) | null) => {
    if (!action) return;
    setStepBusy(key);
    try {
      await action();
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    } finally {
      setStepBusy(null);
    }
  };

  const copyEndpoint = async (value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      pushToast(t("已复制地址：{p0}", { p0: value }), "success");
    } catch {
      pushToast(t("复制失败，请手动选中复制"), "error");
    }
  };

  // 仅依据已生效配置筛选真实可从局域网访问的监听端点，避免推荐回环监听或未保存端口。
  const lanEndpoints = useMemo(() => {
    if (!savedConfig || !platform) return [];
    const port = savedConfig.listen_port;
    const suffix = port === 53 ? "" : `:${port}`;
    const v4Host = savedConfig.listen_host.trim();
    const v4List =
      v4Host === "0.0.0.0"
        ? platform.lan_ipv4
        : v4Host && v4Host !== "127.0.0.1" && !v4Host.startsWith("127.")
          ? [v4Host]
          : [];

    const v6Host = savedConfig.listen_ipv6_host.trim();
    const v6List =
      !savedConfig.listen_ipv6
        ? []
        : v6Host === "::"
          ? platform.lan_ipv6.slice(0, 1)
          : v6Host && v6Host !== "::1"
            ? [v6Host]
            : [];

    return [
      ...v4List.map((ip) => `${ip}${suffix}`),
      ...v6List.map((ip) => (port === 53 ? ip : `[${ip}]:${port}`)),
    ];
  }, [platform, savedConfig]);

  const handleManualRefresh = async () => {
    setRefreshing(true);
    try {
      await refreshAll(true);
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="workspace-container">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>{t("守护概览")}</h1>
          <p>{t("查看后台服务、本机 DNS 接管、查询拦截与流量节省的实时状态。")}</p>
        </div>
        <div className="page-header-actions">
          <div style={{ width: 152 }}>
            <CustomSelect
              value={selectedRangeValue}
              options={rangeOptions}
              disabled={!statisticsEnabled}
              ariaLabel={t("统计范围")}
              onChange={(val) => setStatisticsHours(val === "configured" ? undefined : Number(val))}
            />
          </div>
          <button
            type="button"
            className="btn"
            disabled={refreshing}
            onClick={() => void handleManualRefresh()}
          >
            <RefreshCw size={14} className={refreshing ? "spin" : ""} />
            {t("刷新")}
          </button>
        </div>
      </header>

      {/* 四步守护闭环条 */}
      <section className="surface-panel" aria-label={t("保护链路状态")}>
        <div className="panel-header">
          <div className="panel-header-copy">
            <h2>{t("保护链路状态")}</h2>
            <p>{t("四步全部就绪时，本机或局域网设备的 DNS 解析即受到完整加密与过滤保护。")}</p>
          </div>
          {lanEndpoints.length > 0 && (
            <div className="btn-group">
              <span style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("局域网 DNS 地址")}</span>
              {lanEndpoints.slice(0, 2).map((ep) => (
                <button
                  key={ep}
                  type="button"
                  className="endpoint-pill"
                  title={t("点击复制供路由器或手机配置 DNS")}
                  onClick={() => void copyEndpoint(ep)}
                >
                  <Network size={13} />
                  <span>{ep}</span>
                  <Copy size={12} style={{ color: "var(--text-muted)" }} />
                </button>
              ))}
            </div>
          )}
        </div>

        <div className="pipeline-strip">
          {[
            { key: "service", title: t("1. 后台系统服务"), icon: Wrench, data: serviceStep },
            { key: "engine", title: t("2. DNS 解析引擎"), icon: Activity, data: engineStep },
            { key: "sysdns", title: t("3. 本机系统 DNS"), icon: Globe, data: systemDnsStep },
            { key: "filter", title: t("4. 规则过滤保护"), icon: ShieldCheck, data: filterStep },
          ].map(({ key, title, icon: Icon, data }) => (
            <div key={key} className={`pipeline-step ${data.tone}`}>
              <div className="pipeline-step-head">
                <span className="pipeline-step-title">
                  <Icon size={14} strokeWidth={1.9} />
                  {title}
                </span>
                <StatusBadge
                  tone={
                    data.tone === "ok"
                      ? "success"
                      : data.tone === "warn"
                        ? "warning"
                        : data.tone === "error"
                          ? "danger"
                          : "neutral"
                  }
                >
                  {data.label}
                </StatusBadge>
              </div>
              <p className="pipeline-step-detail">{data.detail}</p>
              {data.actionLabel && data.onAction && (
                <div>
                  <button
                    type="button"
                    className={`btn btn-sm ${data.tone === "ok" ? "" : "btn-primary"}`}
                    disabled={stepBusy !== null || busyAction || configMutationBusy}
                    onClick={() => void runStepAction(key, data.onAction)}
                  >
                    {stepBusy === key ? t("处理中…") : data.actionLabel}
                  </button>
                </div>
              )}
            </div>
          ))}
        </div>
      </section>

      {!statisticsEnabled && (
        <div className="notice-banner info" role="status">
          <span>{t("持久化统计聚合已关闭，当前仅展示本次运行期内存计数（不按时间范围筛选）。")}</span>
        </div>
      )}

      {clampedRetentionHours !== null && (
        <div className="notice-banner info" role="status">
          <span>
            {t("当前统计保留期为 {p0} 小时，已自动按最近 {p0} 小时汇总展示。", {
              p0: clampedRetentionHours,
            })}
          </span>
        </div>
      )}

      {statsFailedForWindow && (
        <div className="notice-banner warning" role="status">
          <span>{t("读取所选统计范围的数据失败：{p0}", { p0: statusStatsError ?? "" })}</span>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void refreshStatusOnly(true, statisticsHours, false)}
          >
            <RefreshCw size={13} />
            {t("重试")}
          </button>
        </div>
      )}

      {/* 四大融合指标 */}
      <section className="grid-4" aria-label={t("核心运行指标")}>
        <article className="kpi-card">
          <div className="kpi-label">
            <span>{t("DNS 查询")}</span>
            <Activity size={14} />
          </div>
          <strong className="kpi-value">
            {!statsMatchesWindow ? "—" : formatCount(queryTotal)}
          </strong>
          <span className="kpi-sub">
            {t("转发 {p0} · 失败 {p1}", {
              p0: formatCount(stats?.forwarded ?? 0),
              p1: formatCount(stats?.failed ?? 0),
            })}
          </span>
        </article>

        <article className="kpi-card">
          <div className="kpi-label">
            <span>{t("已拦截查询")}</span>
            <ShieldAlert size={14} />
          </div>
          <strong className="kpi-value danger">
            {!statsMatchesWindow ? "—" : formatCount(blockedTotal)}
          </strong>
          <span className="kpi-sub">
            {t("拦截率 {p0}", { p0: formatRate(blockedTotal, queryTotal) })}
          </span>
        </article>

        <article className="kpi-card">
          <div className="kpi-label">
            <span>{t("缓存命中率")}</span>
            <Database size={14} />
          </div>
          <strong className="kpi-value accent">
            {!statsMatchesWindow ? "—" : cacheRate}
          </strong>
          <span className="kpi-sub">
            {t("命中 {p0} · 省下 {p1}", {
              p0: formatCount(cacheHits),
              p1: formatBytes(savedBytes),
            })}
          </span>
        </article>

        <article className="kpi-card">
          <div className="kpi-label">
            <span>{t("DNS 报文流量")}</span>
            <HardDrive size={14} />
          </div>
          <strong className="kpi-value">
            {!statsMatchesWindow ? "—" : formatBytes(totalBytes)}
          </strong>
          <span className="kpi-sub">
            {avgUpstreamLatency !== null
              ? t("上游均值 {p0}", { p0: formatElapsedMs(avgUpstreamLatency) })
              : t("每次查询 {p0}", { p0: formatBytes(queryTotal > 0 ? totalBytes / queryTotal : 0) })}
          </span>
        </article>
      </section>

      {/* 交互趋势图 */}
      <section className="surface-panel">
        <div className="panel-header">
          <div className="panel-header-copy">
            <h2>{t("查询与流量趋势")}</h2>
            <p>{t("移动指针查看各时段明细；统计范围自动切换小时或自然日粒度。")}</p>
          </div>
          <div className="segmented-tabs" role="tablist" aria-label={t("趋势指标")}>
            {(
              [
                { id: "queries", label: t("查询量") },
                { id: "blocked", label: t("拦截量") },
                { id: "bytes", label: t("报文流量") },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={trendMode === tab.id}
                className={`segmented-tab${trendMode === tab.id ? " active" : ""}`}
                onClick={() => setTrendMode(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <SparklineChart
          series={series}
          colorVar={
            trendMode === "blocked"
              ? "--chart-blocked"
              : trendMode === "bytes"
                ? "--chart-traffic"
                : "--chart-queries"
          }
          formatValue={trendMode === "bytes" ? formatBytes : formatCount}
          ariaLabel={t("查询与流量趋势")}
        />

        {/* 流量构成精简条 */}
        <div className="grid-3" style={{ paddingTop: 4 }}>
          <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--bg-surface-subtle)", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("客户端方向")}</div>
            <div className="tabular-nums" style={{ fontSize: 15, fontWeight: 650, marginTop: 2 }}>
              {formatBytes(clientBytes)}
            </div>
            <div className="tabular-nums" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
              {t("入 {p0} · 出 {p1}", {
                p0: formatBytes(totals?.client_bytes_in ?? 0),
                p1: formatBytes(totals?.client_bytes_out ?? 0),
              })}
            </div>
          </div>

          <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--bg-surface-subtle)", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("上游方向")}</div>
            <div className="tabular-nums" style={{ fontSize: 15, fontWeight: 650, marginTop: 2 }}>
              {formatBytes(upstreamBytes)}
            </div>
            <div className="tabular-nums" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
              {t("出 {p0} · 入 {p1}", {
                p0: formatBytes(totals?.upstream_bytes_out ?? 0),
                p1: formatBytes(totals?.upstream_bytes_in ?? 0),
              })}
            </div>
          </div>

          <div style={{ padding: "10px 12px", borderRadius: 8, background: "var(--bg-surface-subtle)", border: "1px solid var(--border-subtle)" }}>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("缓存省下的上游流量")}</div>
            <div className="tabular-nums" style={{ fontSize: 15, fontWeight: 650, color: "var(--accent)", marginTop: 2 }}>
              {formatBytes(savedBytes)}
            </div>
            <div style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
              {t("命中本地缓存、未发往上游服务器")}
            </div>
          </div>
        </div>
      </section>

      {/* 域名排行与拦截排行 */}
      <div className="grid-2">
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("请求域名排行")}</h2>
              <p>{t("点击任意域名直接筛选对应查询日志")}</p>
            </div>
            <Globe size={15} style={{ color: "var(--text-muted)" }} />
          </div>
          {topDomains.length === 0 ? (
            <div className="empty-state">
              <strong>{t("暂无域名统计")}</strong>
              <span>{t("产生 DNS 解析流量后将自动展示高频域名")}</span>
            </div>
          ) : (
            <div className="rank-list">
              {topDomains.map(([domain, count]) => {
                const ratio = (count / Math.max(topDomains[0][1], 1)) * 100;
                return (
                  <button
                    key={domain}
                    type="button"
                    className="rank-row"
                    onClick={() => openQueryLogsFor({ domain, filter: "all" })}
                  >
                    <span className="rank-bar" style={{ width: `${ratio}%` }} aria-hidden="true" />
                    <span className="rank-label mono" title={domain}>{domain}</span>
                    <span className="rank-value">{formatCount(count)}</span>
                  </button>
                );
              })}
            </div>
          )}
        </section>

        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("被拦截域名排行")}</h2>
              <p>{t("点击可查看命中规则详情或一键放行")}</p>
            </div>
            <Shield size={15} style={{ color: "var(--danger)" }} />
          </div>
          {topBlockedDomains.length === 0 ? (
            <div className="empty-state">
              <strong>{t("暂无拦截记录")}</strong>
              <span>{t("命中过滤规则的广告或追踪域名会汇总显示于此")}</span>
            </div>
          ) : (
            <div className="rank-list">
              {topBlockedDomains.map(([domain, count]) => {
                const ratio = (count / Math.max(topBlockedDomains[0][1], 1)) * 100;
                return (
                  <button
                    key={domain}
                    type="button"
                    className="rank-row"
                    onClick={() => openQueryLogsFor({ domain, filter: "blocked" })}
                  >
                    <span className="rank-bar danger" style={{ width: `${ratio}%` }} aria-hidden="true" />
                    <span className="rank-label mono" title={domain}>{domain}</span>
                    <span className="rank-value">{formatCount(count)}</span>
                  </button>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* 黑名单命中与上游延迟 */}
      <div className="grid-2">
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("规则清单拦截排行")}</h2>
              <p>{t("评估各过滤清单的实际防护贡献")}</p>
            </div>
            <Filter size={15} style={{ color: "var(--text-muted)" }} />
          </div>
          {topBlocklists.length === 0 ? (
            <div className="empty-state">
              <strong>{t("暂无规则命中")}</strong>
              <span>{t("启用并更新过滤清单后即可统计各来源拦截量")}</span>
            </div>
          ) : (
            <div className="rank-list">
              {topBlocklists.map(([source, count]) => {
                const ratio = (count / Math.max(topBlocklists[0][1], 1)) * 100;
                const label = blocklistSourceLabel(source, filterNames);
                return (
                  <div key={source} className="rank-row" style={{ cursor: "default" }}>
                    <span className="rank-bar danger" style={{ width: `${ratio}%` }} aria-hidden="true" />
                    <span className="rank-label" title={label}>{label}</span>
                    <span className="rank-value">{formatCount(count)}</span>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("上游服务器分布与延迟")}</h2>
              <p>{t("各上游解析请求占比与平均响应耗时")}</p>
            </div>
            <CheckCircle2 size={15} style={{ color: "var(--text-muted)" }} />
          </div>
          {topUpstreams.length === 0 ? (
            <div className="empty-state">
              <strong>{t("暂无上游请求数据")}</strong>
              <span>{t("产生转发请求后将展示每个上游的负载与延迟")}</span>
            </div>
          ) : (
            <div className="rank-list">
              {topUpstreams.map((item) => {
                const latency = upstreamLatencies.find((lat) => lat.upstream === item.upstream);
                const maxReq = Math.max(...topUpstreams.map((row) => row.requests), 1);
                const ratio = (item.requests / maxReq) * 100;
                return (
                  <div key={item.upstream} className="rank-row" style={{ cursor: "default" }}>
                    <span className="rank-bar info" style={{ width: `${ratio}%` }} aria-hidden="true" />
                    <span className="rank-label mono" title={item.upstream}>{item.upstream}</span>
                    <span className="rank-value">
                      {formatCount(item.requests)}
                      {latency ? ` · ${formatElapsedMs(latency.avg_ms)}` : ""}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </section>
      </div>

      {/* 客户端流量与域名流量排行 */}
      {(topClientTraffic.length > 0 || topDomainTraffic.length > 0) && (
        <div className="grid-2">
          <section className="surface-panel">
            <div className="panel-header">
              <div className="panel-header-copy">
                <h2>{t("客户端流量排行")}</h2>
                <p>{t("点击设备可直接查看其查询日志")}</p>
              </div>
              <TriangleAlert size={15} style={{ color: "transparent" }} aria-hidden="true" />
            </div>
            <div className="rank-list">
              {topClientTraffic.map(([client, bytes]) => {
                const ratio = (bytes / Math.max(topClientTraffic[0][1], 1)) * 100;
                const alias = clientNameMap.get(client.toLowerCase());
                return (
                  <button
                    key={client}
                    type="button"
                    className="rank-row"
                    onClick={() => openQueryLogsFor({ search: client, filter: "all" })}
                  >
                    <span className="rank-bar info" style={{ width: `${ratio}%` }} aria-hidden="true" />
                    <span className="rank-label">
                      {alias ? `${alias} (${client})` : client}
                    </span>
                    <span className="rank-value">{formatBytes(bytes)}</span>
                  </button>
                );
              })}
            </div>
          </section>

          <section className="surface-panel">
            <div className="panel-header">
              <div className="panel-header-copy">
                <h2>{t("域名流量排行")}</h2>
                <p>{t("按 DNS 请求与应答累计字节排序")}</p>
              </div>
            </div>
            <div className="rank-list">
              {topDomainTraffic.map(([domain, bytes]) => {
                const ratio = (bytes / Math.max(topDomainTraffic[0][1], 1)) * 100;
                return (
                  <button
                    key={domain}
                    type="button"
                    className="rank-row"
                    onClick={() => openQueryLogsFor({ domain, filter: "all" })}
                  >
                    <span className="rank-bar info" style={{ width: `${ratio}%` }} aria-hidden="true" />
                    <span className="rank-label mono">{domain}</span>
                    <span className="rank-value">{formatBytes(bytes)}</span>
                  </button>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
