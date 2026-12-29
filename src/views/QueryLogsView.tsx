import {
  Activity,
  Bookmark,
  Check,
  Download,
  Pause,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Waypoints,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getQueryLogs } from "../api";
import { blocklistSourceLabel } from "../blocklist-source";
import { CustomSelect } from "../components/CustomSelect";
import { StatusBadge } from "../components/StatusBadge";
import { formatCount, formatElapsedMs, formatLogDate, formatLogTime } from "../format";
import { useI18n } from "../i18n";
import { exportFilteredQueryLogs } from "../query-log-export";
import { queryLogPaginationState } from "../query-log-pagination";
import { activeAdvancedQueryFilterCount, DEFAULT_QUERY_LOG_QUERY } from "../query-log-query";
import { dnsQueryTypeLabel } from "../query-log-render";
import {
  loadSavedQueryLogViews,
  persistSavedQueryLogViews,
  removeSavedQueryLogView,
  upsertSavedQueryLogView,
  type SavedQueryLogView,
} from "../query-log-saved-views";
import { useApp } from "../store/AppContext";
import type { QueryLogPage, QueryLogQuery, QueryLogRecord } from "../types";

const PAGE_SIZE = 50;

function buildQueryFromPrefill(prefill: Partial<QueryLogQuery>): QueryLogQuery {
  return {
    ...DEFAULT_QUERY_LOG_QUERY,
    filter: prefill.filter ?? "all",
    search: prefill.search ?? "",
    domain: prefill.domain ?? null,
    hours: prefill.hours ?? null,
    source: prefill.source ?? "all",
    queryType: prefill.queryType ?? "all",
    sort: prefill.sort ?? "newest",
  };
}

function responseCodeName(code: number): string {
  const map: Record<number, string> = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
  };
  return `${map[code] ?? "RCODE"} (${code})`;
}

export function QueryLogsView() {
  const { t } = useI18n();
  const {
    config,
    windowVisible,
    configMutationBusy,
    getSessionGeneration,
    getSessionSignal,
    queryLogPrefill,
    clearQueryLogPrefill,
    clientNameMap,
    applyQueryLogRuleAction,
    openDiagnosticsFor,
    pushToast,
  } = useApp();

  // 首次挂载直接以预填条件初始化查询，避免先查一次默认无筛选日志再二次重查。
  const [query, setQuery] = useState<QueryLogQuery>(() =>
    queryLogPrefill ? buildQueryFromPrefill(queryLogPrefill) : DEFAULT_QUERY_LOG_QUERY,
  );
  const [searchInput, setSearchInput] = useState(() => queryLogPrefill?.search ?? "");
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [livePaused, setLivePaused] = useState(false);

  const [page, setPage] = useState(1);
  const [cursorStack, setCursorStack] = useState<string[]>([""]);
  const [logPage, setLogPage] = useState<QueryLogPage | null>(null);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);

  const [selectedRecord, setSelectedRecord] = useState<QueryLogRecord | null>(null);
  const [rewriteTarget, setRewriteTarget] = useState("");
  const [rewriteDialogDomain, setRewriteDialogDomain] = useState<string | null>(null);
  const [ruleBusy, setRuleBusy] = useState(false);

  const [savedViews, setSavedViews] = useState<SavedQueryLogView[]>(() => loadSavedQueryLogViews());
  const [selectedViewId, setSelectedViewId] = useState("");
  const [viewNameInput, setViewNameInput] = useState("");

  const abortRef = useRef<AbortController | null>(null);
  const inFlightRef = useRef(false);
  const querySearchRef = useRef(query.search);
  querySearchRef.current = query.search;
  const consumedPrefillNonceRef = useRef<number | null>(
    queryLogPrefill ? queryLogPrefill.nonce : null,
  );

  const filterNames = useMemo(
    () => new Map((config?.filters ?? []).map((item) => [item.id, item.name])),
    [config?.filters],
  );

  // 接收来自概览页或客户端页的钻取跳转参数
  useEffect(() => {
    if (!queryLogPrefill) return;
    if (consumedPrefillNonceRef.current === queryLogPrefill.nonce) {
      clearQueryLogPrefill();
      return;
    }
    consumedPrefillNonceRef.current = queryLogPrefill.nonce;
    const next = buildQueryFromPrefill(queryLogPrefill);
    querySearchRef.current = next.search;
    setQuery(next);
    setSearchInput(next.search);
    setPage(1);
    setCursorStack([""]);
    clearQueryLogPrefill();
  }, [clearQueryLogPrefill, queryLogPrefill]);

  // 搜索输入防抖：仅在搜索词相对当前查询真实变化时更新 query 与游标，避免首进无谓重查。
  useEffect(() => {
    if (searchInput === querySearchRef.current) {
      return;
    }
    const timer = window.setTimeout(() => {
      if (searchInput === querySearchRef.current) {
        return;
      }
      setQuery((prev) => (prev.search === searchInput ? prev : { ...prev, search: searchInput }));
      setPage(1);
      setCursorStack([""]);
    }, 240);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  // Esc 关闭右侧查询详情检查器抽屉
  useEffect(() => {
    if (!selectedRecord) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setSelectedRecord(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedRecord]);

  // 将实际解析后的搜索词作为原始字符串依赖，配置迟到返回但解析词未变时不重复查询。
  const resolvedSearch = useMemo(() => {
    const trimmed = query.search.trim();
    if (!trimmed) return "";
    const lower = trimmed.toLowerCase();
    for (const [ip, name] of clientNameMap.entries()) {
      if (name.toLowerCase() === lower || name.toLowerCase().includes(lower)) {
        return ip;
      }
    }
    return trimmed;
  }, [clientNameMap, query.search]);

  const fetchLogs = useCallback(
    async (targetPage: number, targetCursor: string | null, silent = false) => {
      // 定时后台刷新发现上一轮查询仍在途时直接跳过，避免反复取消慢查询导致首屏始终空白。
      if (silent && inFlightRef.current) {
        return;
      }
      abortRef.current?.abort();
      const controller = new AbortController();
      abortRef.current = controller;
      inFlightRef.current = true;
      const sessionGen = getSessionGeneration();
      if (!silent) setLoading(true);
      try {
        const result = await getQueryLogs(
          {
            ...query,
            search: resolvedSearch,
            page: targetPage,
            pageSize: PAGE_SIZE,
            cursor: query.sort === "slowest" ? null : targetCursor,
          },
          controller.signal,
          silent,
        );
        if (!controller.signal.aborted && sessionGen === getSessionGeneration()) {
          setLogPage(result);
        }
      } catch (error) {
        if (error instanceof DOMException && error.name === "AbortError") {
          return;
        }
        if (!silent && sessionGen === getSessionGeneration()) {
          pushToast(error instanceof Error ? error.message : String(error), "error");
        }
      } finally {
        if (abortRef.current === controller) {
          inFlightRef.current = false;
        }
        if (!controller.signal.aborted && sessionGen === getSessionGeneration()) {
          setLoading(false);
        }
      }
    },
    [getSessionGeneration, pushToast, query, resolvedSearch],
  );

  useEffect(() => {
    const cursor = cursorStack[page - 1] ?? "";
    void fetchLogs(page, cursor, false);
    return () => abortRef.current?.abort();
  }, [cursorStack, fetchLogs, page]);

  // 实时刷新（仅在窗口可见、首页、无搜索筛选、未暂停、未打开抽屉时运行）
  useEffect(() => {
    if (
      !windowVisible ||
      livePaused ||
      page !== 1 ||
      query.filter !== "all" ||
      query.search !== "" ||
      query.domain !== null ||
      activeAdvancedQueryFilterCount(query) > 0 ||
      selectedRecord !== null
    ) {
      return;
    }
    const timer = window.setInterval(() => {
      if (!document.hidden && windowVisible) {
        void fetchLogs(1, "", true);
      }
    }, 4000);
    return () => window.clearInterval(timer);
  }, [fetchLogs, livePaused, page, query, selectedRecord, windowVisible]);

  const pagination = queryLogPaginationState(page, logPage?.total ?? 0, PAGE_SIZE, loading);
  const advancedCount = activeAdvancedQueryFilterCount(query);

  const handleRuleAction = async (domain: string, action: "block" | "allow" | "rewrite", target?: string) => {
    const sessionGen = getSessionGeneration();
    setRuleBusy(true);
    try {
      const result = await applyQueryLogRuleAction(domain, action, target);
      if (!result || sessionGen !== getSessionGeneration()) return;
      pushToast(result.message, "success");
      setRewriteDialogDomain(null);
      setRewriteTarget("");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === getSessionGeneration()) {
        setRuleBusy(false);
      }
    }
  };

  const handleExport = async () => {
    const sessionGen = getSessionGeneration();
    const signal = getSessionSignal();
    setExporting(true);
    try {
      const result = await exportFilteredQueryLogs(
        { ...query, search: resolvedSearch },
        undefined,
        filterNames,
        {
          signal,
          isSessionValid: () => sessionGen === getSessionGeneration(),
        },
      );
      if (result && sessionGen === getSessionGeneration()) {
        pushToast(
          result.truncated
            ? t("已导出前 {p0} 条记录（共 {p1} 条）", { p0: result.exported, p1: result.total })
            : t("已导出 {p0} 条查询日志", { p0: result.exported }),
          "success",
        );
      }
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === getSessionGeneration()) {
        setExporting(false);
      }
    }
  };

  const handleSaveView = () => {
    try {
      const next = upsertSavedQueryLogView(savedViews, viewNameInput, query);
      setSavedViews(next);
      persistSavedQueryLogViews(next);
      setViewNameInput("");
      pushToast(t("已保存当前查询视图"), "success");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    }
  };

  const handleDeleteView = () => {
    if (!selectedViewId) return;
    const next = removeSavedQueryLogView(savedViews, selectedViewId);
    setSavedViews(next);
    persistSavedQueryLogViews(next);
    setSelectedViewId("");
    pushToast(t("已删除保存的视图"), "info");
  };

  const sourceLabel = (record: QueryLogRecord): string => {
    switch (record.response_source) {
      case "upstream":
        return record.upstream_server ? record.upstream_server : t("上游 DNS");
      case "cache":
        return t("DNS 缓存命中");
      case "rewrite":
        return t("本地 DNS 重写");
      case "blocked":
        return record.rule_source ? blocklistSourceLabel(record.rule_source, filterNames) : t("过滤器拦截");
      case "refused":
        return t("本地拒绝");
      case "local_reverse":
        return t("本地私网反查");
      default:
        return t("本地响应");
    }
  };

  const clientDisplay = (ip: string | null) => {
    if (!ip) return { primary: t("未知客户端"), secondary: null as string | null };
    const name = clientNameMap.get(ip.toLowerCase());
    return name ? { primary: name, secondary: ip } : { primary: ip, secondary: null };
  };

  return (
    <div className="workspace-container">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>{t("查询日志")}</h1>
          <p>{t("点击任意记录展开右侧详情检查器，查看完整 DNS 应答与规则命中链，或一键拦截、放行与诊断。")}</p>
        </div>
        <div className="page-header-actions">
          <button
            type="button"
            className="btn"
            onClick={() => setLivePaused((prev) => !prev)}
          >
            {livePaused ? <Play size={14} /> : <Pause size={14} />}
            {livePaused ? t("恢复实时刷新") : t("暂停实时刷新")}
          </button>
          <button
            type="button"
            className="btn"
            disabled={exporting}
            onClick={() => void handleExport()}
          >
            <Download size={14} />
            {exporting ? t("导出中…") : t("导出 CSV")}
          </button>
          <button
            type="button"
            className="btn"
            disabled={loading}
            onClick={() => void fetchLogs(page, cursorStack[page - 1] ?? "", false)}
          >
            <RefreshCw size={14} className={loading ? "spin" : ""} />
            {t("刷新")}
          </button>
        </div>
      </header>

      {config && !config.query_log_enabled && (
        <div className="notice-banner warning">
          <span>{t("查询日志当前已关闭，新的 DNS 解析不会被写入数据库。可在“设置与关于”中重新开启。")}</span>
        </div>
      )}

      {/* 搜索与筛选工具栏 */}
      <section className="surface-panel" style={{ gap: 12 }}>
        <div className="toolbar-row">
          <div className="search-input-wrap">
            <Search size={15} strokeWidth={1.8} />
            <input
              className="text-input"
              type="search"
              value={searchInput}
              aria-label={t("搜索域名或客户端")}
              placeholder={t("搜索域名、客户端 IP 或设备名称…")}
              onChange={(e) => setSearchInput(e.target.value)}
            />
          </div>

          <div className="segmented-tabs" role="tablist" aria-label={t("查询日志状态筛选")}>
            {(
              [
                { id: "all", label: t("全部") },
                { id: "processed", label: t("已放行") },
                { id: "blocked", label: t("已拦截") },
                { id: "failed", label: t("失败") },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={query.filter === item.id}
                className={`segmented-tab${query.filter === item.id ? " active" : ""}`}
                onClick={() => {
                  setQuery((prev) => ({ ...prev, filter: item.id }));
                  setPage(1);
                  setCursorStack([""]);
                }}
              >
                {item.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            className="btn"
            aria-expanded={advancedOpen}
            onClick={() => setAdvancedOpen((prev) => !prev)}
          >
            <SlidersHorizontal size={14} />
            {t("更多筛选")}
            {advancedCount > 0 && <StatusBadge tone="info">{advancedCount}</StatusBadge>}
          </button>
        </div>

        {query.domain && (
          <div className="notice-banner info">
            <span>{t("当前正按精确域名筛选：{p0}", { p0: query.domain })}</span>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                setQuery((prev) => ({ ...prev, domain: null }));
                setPage(1);
                setCursorStack([""]);
              }}
            >
              <X size={13} />
              {t("清除精确域名")}
            </button>
          </div>
        )}

        {advancedOpen && (
          <div className="stack-sm" style={{ paddingTop: 6, borderTop: "1px solid var(--border-subtle)" }}>
            <div className="grid-4">
              <div className="field">
                <span className="field-label">{t("时间范围")}</span>
                <CustomSelect
                  value={query.hours === null ? "configured" : String(query.hours)}
                  options={[
                    { value: "configured", label: t("按日志保留设置") },
                    { value: "1", label: t("最近 1 小时") },
                    { value: "24", label: t("最近 24 小时") },
                    { value: "168", label: t("最近 7 天") },
                    { value: "720", label: t("最近 30 天") },
                  ]}
                  onChange={(val) => {
                    setQuery((prev) => ({ ...prev, hours: val === "configured" ? null : Number(val) }));
                    setPage(1);
                    setCursorStack([""]);
                  }}
                />
              </div>

              <div className="field">
                <span className="field-label">{t("响应来源")}</span>
                <CustomSelect
                  value={query.source}
                  options={[
                    { value: "all", label: t("全部来源") },
                    { value: "upstream", label: t("上游服务器") },
                    { value: "cache", label: t("DNS 缓存") },
                    { value: "rewrite", label: t("DNS 重写") },
                    { value: "local_reverse", label: t("本地反查") },
                    { value: "blocked", label: t("过滤规则") },
                    { value: "refused", label: t("拒绝响应") },
                  ]}
                  onChange={(val) => {
                    setQuery((prev) => ({ ...prev, source: val }));
                    setPage(1);
                    setCursorStack([""]);
                  }}
                />
              </div>

              <div className="field">
                <span className="field-label">{t("查询类型")}</span>
                <CustomSelect
                  value={query.queryType}
                  options={[
                    { value: "all", label: t("全部类型") },
                    { value: "a", label: t("A（IPv4）") },
                    { value: "aaaa", label: t("AAAA（IPv6）") },
                    { value: "https", label: "HTTPS" },
                    { value: "other", label: t("其他类型") },
                  ]}
                  onChange={(val) => {
                    setQuery((prev) => ({ ...prev, queryType: val }));
                    setPage(1);
                    setCursorStack([""]);
                  }}
                />
              </div>

              <div className="field">
                <span className="field-label">{t("排序方式")}</span>
                <CustomSelect
                  value={query.sort}
                  options={[
                    { value: "newest", label: t("最新优先") },
                    { value: "oldest", label: t("最早优先") },
                    { value: "slowest", label: t("最慢优先") },
                  ]}
                  onChange={(val) => {
                    setQuery((prev) => ({ ...prev, sort: val }));
                    setPage(1);
                    setCursorStack([""]);
                  }}
                />
              </div>
            </div>

            <div className="toolbar-row" style={{ paddingTop: 4 }}>
              <div style={{ width: 200 }}>
                <CustomSelect
                  value={selectedViewId}
                  options={[
                    { value: "", label: t("选择已保存视图…") },
                    ...savedViews.map((v) => ({ value: v.id, label: v.name })),
                  ]}
                  onChange={(id) => {
                    setSelectedViewId(id);
                    const found = savedViews.find((item) => item.id === id);
                    if (found) {
                      setQuery(found.query);
                      setSearchInput(found.query.search);
                      setPage(1);
                      setCursorStack([""]);
                    }
                  }}
                />
              </div>
              <input
                className="text-input"
                style={{ width: 200 }}
                value={viewNameInput}
                maxLength={40}
                placeholder={t("视图名称，如 慢查询")}
                onChange={(e) => setViewNameInput(e.target.value)}
              />
              <button type="button" className="btn btn-sm" onClick={handleSaveView}>
                <Bookmark size={13} />
                {t("保存视图")}
              </button>
              {selectedViewId && (
                <button type="button" className="btn btn-sm" onClick={handleDeleteView}>
                  <Trash2 size={13} />
                  {t("删除视图")}
                </button>
              )}
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                style={{ marginLeft: "auto" }}
                onClick={() => {
                  setQuery(DEFAULT_QUERY_LOG_QUERY);
                  setSearchInput("");
                  setSelectedViewId("");
                  setPage(1);
                  setCursorStack([""]);
                }}
              >
                <RotateCcw size={13} />
                {t("重置筛选")}
              </button>
            </div>
          </div>
        )}
      </section>

      {/* 日志主表 */}
      <section className="data-table-wrap">
        <table className="data-table query-log-table">
          <thead>
            <tr>
              <th style={{ width: 100 }}>{t("时间")}</th>
              <th>{t("请求域名")}</th>
              <th style={{ width: 108 }}>{t("类型")}</th>
              <th style={{ width: "25%" }}>{t("响应结果")}</th>
              <th style={{ width: 136 }}>{t("客户端")}</th>
              <th style={{ width: 96, textAlign: "right" }}>{t("耗时")}</th>
            </tr>
          </thead>
          <tbody>
            {!logPage || logPage.records.length === 0 ? (
              <tr>
                <td colSpan={6}>
                  <div className="empty-state">
                    <strong>{loading ? t("正在读取查询日志…") : t("当前筛选条件下暂无查询记录")}</strong>
                    <span>
                      {loading
                        ? t("正在从本地数据库读取最近 DNS 解析记录，请稍候。")
                        : t("尝试放宽筛选条件，或稍后刷新查看最新 DNS 请求。")}
                    </span>
                  </div>
                </td>
              </tr>
            ) : (
              logPage.records.map((record) => {
                const client = clientDisplay(record.client_ip);
                const duration = record.processing_duration_ms ?? record.upstream_duration_ms;
                const isSelected = selectedRecord?.id === record.id;
                return (
                  <tr
                    key={record.id}
                    className={`clickable${isSelected ? " selected" : ""}${record.blocked ? " row-blocked" : ""}`}
                    onClick={() => setSelectedRecord(record)}
                  >
                    <td className="tabular-nums">
                      <div style={{ fontWeight: 560 }}>{formatLogTime(record.timestamp)}</div>
                      <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                        {formatLogDate(record.timestamp)}
                      </div>
                    </td>
                    <td>
                      <div className="mono" style={{ fontWeight: 550, wordBreak: "break-all" }}>
                        {record.domain}
                      </div>
                      {record.matched_rule && (
                        <div
                          className="mono"
                          style={{
                            fontSize: 11.5,
                            color: record.blocked
                              ? "var(--danger-text)"
                              : record.response_source === "rewrite"
                                ? "var(--warning-text)"
                                : "var(--success-text)",
                            marginTop: 2,
                            wordBreak: "break-all",
                          }}
                        >
                          {record.matched_rule}
                        </div>
                      )}
                    </td>
                    <td>
                      <StatusBadge tone="neutral">
                        {dnsQueryTypeLabel(record.query_type)}
                        {record.transport ? ` · ${record.transport.toUpperCase()}` : ""}
                      </StatusBadge>
                    </td>
                    <td>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "nowrap", minWidth: 0 }}>
                        <StatusBadge
                          tone={
                            record.failed
                              ? "danger"
                              : record.blocked
                                ? "danger"
                                : record.response_source === "cache"
                                  ? "info"
                                  : record.response_source === "rewrite"
                                    ? "warning"
                                    : "success"
                          }
                        >
                          {record.failed
                            ? t("失败")
                            : record.blocked
                              ? t("已拦截")
                              : record.response_source === "refused"
                                ? t("已拒绝")
                                : t("已放行")}
                        </StatusBadge>
                        <span
                          style={{
                            fontSize: 12,
                            color: "var(--text-secondary)",
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            minWidth: 0,
                            flex: 1,
                          }}
                          title={sourceLabel(record)}
                        >
                          {sourceLabel(record)}
                        </span>
                      </div>
                    </td>
                    <td>
                      <div className="query-log-client-primary" style={{ fontWeight: 520 }} title={client.primary}>
                        {client.primary}
                      </div>
                      {client.secondary && (
                        <div
                          className="mono query-log-client-secondary"
                          style={{ fontSize: 11.5, color: "var(--text-muted)" }}
                          title={client.secondary}
                        >
                          {client.secondary}
                        </div>
                      )}
                    </td>
                    <td
                      className="tabular-nums"
                      style={{ textAlign: "right", color: "var(--text-secondary)", whiteSpace: "nowrap" }}
                    >
                      {duration !== null ? formatElapsedMs(duration) : "-"}
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </section>

      {/* 分页条 */}
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <span style={{ fontSize: 12.5, color: "var(--text-muted)" }} className="tabular-nums">
          {loading && !logPage
            ? t("正在加载记录…")
            : logPage && logPage.total > 0
              ? t("第 {p0}-{p1} 条，共 {p2} 条记录", {
                  p0: formatCount(pagination.start),
                  p1: formatCount(pagination.end),
                  p2: formatCount(logPage.total),
                })
              : t("0 条记录")}
        </span>
        <div className="btn-group">
          <button
            type="button"
            className="btn btn-sm"
            disabled={pagination.previousDisabled}
            onClick={() => setPage((prev) => Math.max(1, prev - 1))}
          >
            {t("上一页")}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={pagination.nextDisabled || (query.sort !== "slowest" && !logPage?.next_cursor)}
            onClick={() => {
              const nextCursor = logPage?.next_cursor ?? "";
              setCursorStack((prev) => {
                const copy = prev.slice(0, page);
                copy.push(nextCursor);
                return copy;
              });
              setPage((prev) => prev + 1);
            }}
          >
            {t("下一页")}
          </button>
        </div>
      </div>

      {/* 右侧详情 Inspector 抽屉 */}
      {selectedRecord && (
        <div
          className="drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label={t("查询详情检查器")}
          onClick={(e) => {
            if (e.target === e.currentTarget) setSelectedRecord(null);
          }}
        >
          <div className="drawer-panel">
            <div className="drawer-header">
              <div style={{ minWidth: 0 }}>
                <h3 className="mono" style={{ fontSize: 15, wordBreak: "break-all" }}>
                  {selectedRecord.domain}
                </h3>
                <div style={{ display: "flex", gap: 6, marginTop: 6, flexWrap: "wrap" }}>
                  <StatusBadge tone={selectedRecord.failed || selectedRecord.blocked ? "danger" : "success"}>
                    {selectedRecord.failed ? t("失败") : selectedRecord.blocked ? t("已拦截") : t("已放行")}
                  </StatusBadge>
                  <StatusBadge tone="neutral">{dnsQueryTypeLabel(selectedRecord.query_type)}</StatusBadge>
                  {selectedRecord.transport && (
                    <StatusBadge tone="neutral">{selectedRecord.transport.toUpperCase()}</StatusBadge>
                  )}
                </div>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                aria-label={t("关闭")}
                onClick={() => setSelectedRecord(null)}
              >
                <X size={16} />
              </button>
            </div>

            <div className="drawer-body">
              <section className="stack-sm">
                <h4 style={{ fontSize: 12.5, color: "var(--text-muted)" }}>{t("请求与响应摘要")}</h4>
                <dl className="kv-list">
                  <div className="kv-row">
                    <dt>{t("时间")}</dt>
                    <dd className="tabular-nums">
                      {formatLogDate(selectedRecord.timestamp)} {formatLogTime(selectedRecord.timestamp)}
                    </dd>
                  </div>
                  <div className="kv-row">
                    <dt>{t("客户端")}</dt>
                    <dd className="mono">
                      {(() => {
                        const c = clientDisplay(selectedRecord.client_ip);
                        return c.secondary ? `${c.primary} (${c.secondary})` : c.primary;
                      })()}
                    </dd>
                  </div>
                  <div className="kv-row">
                    <dt>{t("响应来源")}</dt>
                    <dd>{sourceLabel(selectedRecord)}</dd>
                  </div>
                  {selectedRecord.response && (
                    <div className="kv-row">
                      <dt>{t("响应代码")}</dt>
                      <dd className="mono">{responseCodeName(selectedRecord.response.code)}</dd>
                    </div>
                  )}
                  {selectedRecord.upstream_server && (
                    <div className="kv-row">
                      <dt>{t("上游服务器")}</dt>
                      <dd className="mono">{selectedRecord.upstream_server}</dd>
                    </div>
                  )}
                  {selectedRecord.upstream_duration_ms !== null && (
                    <div className="kv-row">
                      <dt>{t("上游耗时")}</dt>
                      <dd className="tabular-nums">{formatElapsedMs(selectedRecord.upstream_duration_ms)}</dd>
                    </div>
                  )}
                  {selectedRecord.processing_duration_ms !== null && (
                    <div className="kv-row">
                      <dt>{t("总处理耗时")}</dt>
                      <dd className="tabular-nums">{formatElapsedMs(selectedRecord.processing_duration_ms)}</dd>
                    </div>
                  )}
                  {selectedRecord.error && (
                    <div className="kv-row">
                      <dt>{t("错误信息")}</dt>
                      <dd style={{ color: "var(--danger-text)" }}>{selectedRecord.error}</dd>
                    </div>
                  )}
                </dl>
              </section>

              {selectedRecord.matched_rule && (
                <section className="stack-sm">
                  <h4 style={{ fontSize: 12.5, color: "var(--text-muted)" }}>{t("规则命中链")}</h4>
                  <dl className="kv-list">
                    <div className="kv-row">
                      <dt>{t("命中规则")}</dt>
                      <dd className="mono">{selectedRecord.matched_rule}</dd>
                    </div>
                    <div className="kv-row">
                      <dt>{t("来源清单")}</dt>
                      <dd>
                        {selectedRecord.rule_source
                          ? blocklistSourceLabel(selectedRecord.rule_source, filterNames)
                          : "-"}
                      </dd>
                    </div>
                    <div className="kv-row">
                      <dt>{t("important 覆盖")}</dt>
                      <dd>{selectedRecord.important_overrode ? t("是") : t("否")}</dd>
                    </div>
                    {selectedRecord.allowlist_rule && (
                      <div className="kv-row">
                        <dt>allowlist</dt>
                        <dd className="mono">{selectedRecord.allowlist_rule}</dd>
                      </div>
                    )}
                  </dl>
                </section>
              )}

              {selectedRecord.response && selectedRecord.response.answers.length > 0 && (
                <section className="stack-sm">
                  <h4 style={{ fontSize: 12.5, color: "var(--text-muted)" }}>
                    {t("DNS 应答记录（{p0} 条）", { p0: selectedRecord.response.answer_count })}
                  </h4>
                  <div className="stack-sm">
                    {selectedRecord.response.answers.map((ans, idx) => (
                      <div
                        key={`${ans.record_type}-${ans.value}-${idx}`}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 8,
                          padding: "8px 10px",
                          borderRadius: 8,
                          border: "1px solid var(--border-subtle)",
                          background: "var(--bg-surface-subtle)",
                        }}
                      >
                        <StatusBadge tone="neutral">{dnsQueryTypeLabel(ans.record_type)}</StatusBadge>
                        <code style={{ flex: 1, fontSize: 12.5, wordBreak: "break-all" }}>{ans.value}</code>
                        <span className="tabular-nums" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                          TTL {ans.ttl}s
                        </span>
                      </div>
                    ))}
                  </div>
                </section>
              )}
            </div>

            <div className="drawer-footer">
              {selectedRecord.blocked ? (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={ruleBusy || configMutationBusy}
                  onClick={() => void handleRuleAction(selectedRecord.domain, "allow")}
                >
                  <ShieldCheck size={14} />
                  {t("一键放行")}
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={ruleBusy || configMutationBusy}
                  onClick={() => void handleRuleAction(selectedRecord.domain, "block")}
                >
                  <ShieldBan size={14} />
                  {t("一键拦截")}
                </button>
              )}

              <button
                type="button"
                className="btn btn-sm"
                disabled={ruleBusy || configMutationBusy}
                onClick={() => {
                  setRewriteDialogDomain(selectedRecord.domain);
                  setRewriteTarget("");
                }}
              >
                <Waypoints size={14} />
                {t("添加重写")}
              </button>

              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  const rec = selectedRecord;
                  setSelectedRecord(null);
                  openDiagnosticsFor(
                    rec.domain,
                    dnsQueryTypeLabel(rec.query_type),
                    rec.client_ip,
                  );
                }}
              >
                <Activity size={14} />
                {t("深度诊断")}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* 添加重写快捷弹窗 */}
      {rewriteDialogDomain && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget && !ruleBusy) setRewriteDialogDomain(null);
          }}
        >
          <div className="modal-panel" style={{ maxWidth: 440 }}>
            <div className="modal-header">
              <h3>{t("添加本地 DNS 重写")}</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                aria-label={t("关闭")}
                onClick={() => setRewriteDialogDomain(null)}
              >
                <X size={16} />
              </button>
            </div>
            <div className="modal-body">
              <div style={{ fontSize: 13 }}>
                {t("域名：")}
                <strong className="mono">{rewriteDialogDomain}</strong>
              </div>
              <label className="field">
                <span className="field-label">{t("目标 IP 地址")}</span>
                <input
                  className="text-input mono"
                  value={rewriteTarget}
                  placeholder="192.168.1.10"
                  autoFocus
                  onChange={(e) => setRewriteTarget(e.target.value)}
                />
                <span className="field-help">{t("填写 IPv4 或 IPv6 地址，保存后立即热更新生效。")}</span>
              </label>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn" onClick={() => setRewriteDialogDomain(null)}>
                {t("取消")}
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={ruleBusy || configMutationBusy || !rewriteTarget.trim()}
                onClick={() => void handleRuleAction(rewriteDialogDomain, "rewrite", rewriteTarget.trim())}
              >
                <Check size={14} />
                {t("保存重写")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
