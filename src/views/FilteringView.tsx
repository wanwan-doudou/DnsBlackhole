import {
  ArrowDown,
  ArrowUp,
  BookOpen,
  Code2,
  Plus,
  RefreshCw,
  Search,
  Sparkles,
  Table2,
  Trash2,
  X,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { analyzeCustomRules } from "../api";
import { FilterProxyFields } from "../components/FilterProxyFields";
import { StatusBadge } from "../components/StatusBadge";
import { SettingSwitchRow, Switch } from "../components/Switch";
import { ConfigUnavailablePanel } from "../components/ViewState";
import { formatCount, formatTime } from "../format";
import { useI18n } from "../i18n";
import { appendDnsRewrite, parseDnsRewrites, removeDnsRewriteAt } from "../rewrites-model";
import { useApp } from "../store/AppContext";
import type {
  FilterPresetItem,
  FilterProxyMode,
  FilterSubscription,
  FilterUpdateProgress,
  RuleAnalysis,
} from "../types";

export function FilteringView() {
  const { t } = useI18n();
  const {
    isDesktop,
    config,
    presets,
    detectedSystemProxy,
    filteringTab,
    pendingFieldFocus,
    configMutationBusy,
    manualFilterUpdateActive,
    filterUpdateTaskId,
    pendingCancelIds,
    readFilterUpdateProgress,
    configSyncRequired,
    getSessionGeneration,
    navigate,
    updateConfig,
    runManualFilterUpdateAction,
    cancelManualFilterUpdateAction,
    syncAuthoritativeConfigFields,
    pushToast,
  } = useApp();

  const [showCatalog, setShowCatalog] = useState(false);
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [newName, setNewName] = useState("");
  const [newUrl, setNewUrl] = useState("");

  const [progress, setProgress] = useState<FilterUpdateProgress | null>(null);
  const ownedRecord = filterUpdateTaskId
    ? progress?.recent_tasks?.find((task) => task.task_id === filterUpdateTaskId)
    : null;
  const finished = filterUpdateTaskId && (ownedRecord
    ? ownedRecord.phase === "finished"
    : progress?.last_finished_task_id === filterUpdateTaskId);
  const effectiveUpdatingFilters = filterUpdateTaskId ? !finished : progress?.running === true;
  const cancelTarget = filterUpdateTaskId ?? (progress?.running ? progress.task_id : null);
  const filterCancelPending = Boolean(cancelTarget && pendingCancelIds.includes(cancelTarget));
  const matchingProgress = !filterUpdateTaskId || progress?.task_id === filterUpdateTaskId;
  const cancelRequested = ownedRecord?.cancel_requested ?? (matchingProgress && progress?.cancel_requested);

  // 自定义规则编辑器状态
  const [ruleSearch, setRuleSearch] = useState("");
  const [analysis, setAnalysis] = useState<RuleAnalysis | null>(null);
  const ruleTextareaRef = useRef<HTMLTextAreaElement>(null);
  const gutterRef = useRef<HTMLPreElement>(null);

  // DNS 重写结构化视图状态
  const [rewriteViewMode, setRewriteViewMode] = useState<"table" | "raw">("table");
  const [rwDomain, setRwDomain] = useState("");
  const [rwTarget, setRwTarget] = useState("");
  const [rwComment, setRwComment] = useState("");

  // 校验或后端报错定位到 DNS 重写文本域时自动切到原始文本视图，避免默认表格下节点未挂载。
  useEffect(() => {
    if (pendingFieldFocus?.fieldId === "dns_rewrites") {
      setRewriteViewMode("raw");
    }
  }, [pendingFieldFocus]);

  // 实时分析自定义规则
  useEffect(() => {
    if (filteringTab !== "rules" || !config) return;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void analyzeCustomRules(config.blacklist)
        .then((result) => {
          if (!cancelled) setAnalysis(result);
        })
        .catch(() => {});
    }, 260);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [config?.blacklist, filteringTab]);

  // 请求返回后再安排下一次轮询。页面、取消确认和重同步共用 AppContext 的在途请求。
  useEffect(() => {
    let active = true;
    let timer: number | undefined;
    let watchingRemote = false;
    const session = getSessionGeneration();
    const current = () => active && session === getSessionGeneration();
    const poll = async () => {
      const snapshot = await readFilterUpdateProgress().catch(() => null);
      if (!current()) return;
      if (snapshot) {
        setProgress(snapshot);
        if (filterUpdateTaskId) {
          const record = snapshot.recent_tasks?.find((task) => task.task_id === filterUpdateTaskId);
          if (record ? record.phase === "finished" : snapshot.last_finished_task_id === filterUpdateTaskId) return;
          if (!manualFilterUpdateActive && !record && !snapshot.running) return;
        } else {
          if (watchingRemote && !snapshot.running) void syncAuthoritativeConfigFields(["filters"]);
          watchingRemote = snapshot.running;
        }
      }
      if (filterUpdateTaskId || watchingRemote) {
        timer = window.setTimeout(() => void poll(), 600);
      }
    };
    void poll();
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [filterUpdateTaskId, getSessionGeneration, manualFilterUpdateActive, readFilterUpdateProgress, syncAuthoritativeConfigFields]);

  const rewriteEntries = useMemo(
    () => parseDnsRewrites(config?.dns_rewrites ?? ""),
    [config?.dns_rewrites],
  );

  const lineNumbers = useMemo(() => {
    const count = Math.max(1, (config?.blacklist ?? "").split(/\r?\n/).length);
    return Array.from({ length: count }, (_, idx) => String(idx + 1)).join("\n");
  }, [config?.blacklist]);

  if (!config) {
    return (
      <ConfigUnavailablePanel
        title={t("过滤与重写")}
        description={t("管理远程黑名单订阅、自定义拦截/放行规则与本地 DNS 重写；保存后自动热更新，无需重启 DNS。")}
      />
    );
  }

  const subscribedUrls = new Set(config.filters.map((item) => item.url.trim().toLowerCase()));

  const handleSubscribePreset = (preset: FilterPresetItem) => {
    if (subscribedUrls.has(preset.url.trim().toLowerCase())) {
      pushToast(t("该规则清单已在订阅列表中"), "info");
      return;
    }
    const existingIds = new Set(config.filters.map((f) => f.id.toLowerCase()));
    let id = preset.id;
    let suffix = 2;
    while (existingIds.has(id.toLowerCase())) {
      id = `${preset.id}-${suffix}`;
      suffix += 1;
    }
    const item: FilterSubscription = {
      id,
      name: preset.name,
      url: preset.url,
      enabled: true,
      rule_count: 0,
      block_rule_count: 0,
      allow_rule_count: 0,
      ignored_rule_count: 0,
      ignored_comment_count: 0,
      ignored_regex_count: 0,
      ignored_unsupported_count: 0,
      ignored_invalid_count: 0,
      last_updated: null,
      last_error: null,
    };
    updateConfig((prev) => ({ ...prev, filters: [...prev.filters, item] }));
    pushToast(t("已添加 {p0} 到草稿，保存后可立即拉取规则", { p0: preset.name }), "success");
  };

  const handleAddCustomFilter = () => {
    const cleanName = newName.trim();
    const cleanUrl = newUrl.trim();
    if (!cleanName || !cleanUrl) {
      pushToast(t("请填写清单名称与订阅地址"), "error");
      return;
    }
    const id = `custom-${Date.now().toString(36)}`;
    const item: FilterSubscription = {
      id,
      name: cleanName,
      url: cleanUrl,
      enabled: true,
      rule_count: 0,
      block_rule_count: 0,
      allow_rule_count: 0,
      ignored_rule_count: 0,
      ignored_comment_count: 0,
      ignored_regex_count: 0,
      ignored_unsupported_count: 0,
      ignored_invalid_count: 0,
      last_updated: null,
      last_error: null,
    };
    updateConfig((prev) => ({ ...prev, filters: [...prev.filters, item] }));
    setNewName("");
    setNewUrl("");
    setAddModalOpen(false);
    pushToast(t("已添加自定义清单到草稿"), "success");
  };

  const handleMoveFilter = (index: number, delta: number) => {
    const target = index + delta;
    if (target < 0 || target >= config.filters.length) return;
    updateConfig((prev) => {
      const next = [...prev.filters];
      const [moved] = next.splice(index, 1);
      next.splice(target, 0, moved);
      return { ...prev, filters: next };
    });
  };

  const handleRunFilterUpdate = async (filterIds?: string[]) => {
    if (effectiveUpdatingFilters || configMutationBusy || configSyncRequired) {
      if (configSyncRequired) {
        pushToast(t("后台配置状态尚未确认，请先重新同步后再保存更改"), "warning");
      } else if (configMutationBusy) {
        pushToast(t("正在提交其他配置更改，请稍候重试"), "info");
      }
      return;
    }
    const sessionGen = getSessionGeneration();
    setProgress(null);
    try {
      const result = await runManualFilterUpdateAction(filterIds);
      if (!result || sessionGen !== getSessionGeneration()) return;
      pushToast(result.message, result.failed > 0 ? "warning" : result.config_committed ? "success" : "info");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === getSessionGeneration()) setProgress(null);
    }
  };

  const handleCancelFilterUpdate = async () => {
    if (!cancelTarget || filterCancelPending) return;
    const sessionGen = getSessionGeneration();
    try {
      await cancelManualFilterUpdateAction(cancelTarget);
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    }
  };

  const handleJumpToRuleSearch = () => {
    const term = ruleSearch.trim().toLowerCase();
    const textarea = ruleTextareaRef.current;
    if (!term || !textarea) return;
    const text = textarea.value.toLowerCase();
    const start = textarea.selectionEnd ?? 0;
    let found = text.indexOf(term, start);
    if (found < 0) {
      found = text.indexOf(term, 0);
    }
    if (found >= 0) {
      textarea.focus();
      textarea.setSelectionRange(found, found + term.length);
    } else {
      pushToast(t("未找到匹配的规则文本"), "info");
    }
  };

  const jumpToRuleLine = (lineNumber: number) => {
    const textarea = ruleTextareaRef.current;
    if (!textarea) return;
    const lines = textarea.value.split("\n");
    let offset = 0;
    for (let i = 0; i < Math.min(lineNumber - 1, lines.length); i += 1) {
      offset += lines[i].length + 1;
    }
    const lineLen = lines[lineNumber - 1]?.length ?? 0;
    textarea.focus();
    textarea.setSelectionRange(offset, offset + lineLen);
  };

  const handleAddRewriteRow = () => {
    if (!rwDomain.trim() || !rwTarget.trim()) {
      pushToast(t("请填写域名与重写目标值"), "error");
      return;
    }
    updateConfig((prev) => ({
      ...prev,
      dns_rewrites: appendDnsRewrite(prev.dns_rewrites, rwDomain, rwTarget, rwComment),
    }));
    setRwDomain("");
    setRwTarget("");
    setRwComment("");
  };

  return (
    <div className="workspace-container">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>{t("过滤与重写")}</h1>
          <p>{t("管理远程黑名单订阅、自定义拦截/放行规则与本地 DNS 重写；保存后自动热更新，无需重启 DNS。")}</p>
        </div>
        <div className="segmented-tabs" role="tablist" aria-label={t("过滤器分类")}>
          {(
            [
              { id: "blocklists", label: t("黑名单订阅") },
              { id: "rules", label: t("自定义规则") },
              { id: "rewrites", label: t("DNS 重写") },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={filteringTab === tab.id}
              className={`segmented-tab${filteringTab === tab.id ? " active" : ""}`}
              onClick={() => navigate("filtering", { filteringTab: tab.id })}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </header>

      {/* 子页签 1：远程黑名单订阅 */}
      {filteringTab === "blocklists" && (
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("远程黑名单订阅")}</h2>
              <p>{t("支持 AdGuard Home 语法与 Hosts 风格清单；更新失败时自动保留上一份有效缓存。")}</p>
            </div>
            <div className="btn-group">
              <button
                type="button"
                className="btn"
                onClick={() => setShowCatalog((prev) => !prev)}
              >
                <Sparkles size={14} />
                {showCatalog ? t("收起精选目录") : t("精选规则目录")}
              </button>
              <button type="button" className="btn" onClick={() => setAddModalOpen(true)}>
                <Plus size={14} />
                {t("添加自定义清单")}
              </button>
              {effectiveUpdatingFilters ? (
                <button
                  type="button"
                  key={`cancel-${cancelTarget ?? "anonymous"}`}
                  className="btn btn-danger"
                  disabled={!cancelTarget?.trim() || filterCancelPending || cancelRequested}
                  onClick={() => void handleCancelFilterUpdate()}
                >
                  {t("取消更新")}
                </button>
              ) : (
                <button
                  type="button"
                  key="start-update"
                  className="btn btn-primary"
                  disabled={configMutationBusy || configSyncRequired}
                  onClick={() => void handleRunFilterUpdate()}
                >
                  <RefreshCw size={14} />
                  {t("立即更新全部")}
                </button>
              )}
            </div>
          </div>

          {effectiveUpdatingFilters && matchingProgress && progress?.running && (
            <div className="notice-banner info">
              <span>
                {t("正在更新过滤清单：{p0}/{p1}（成功 {p2}，失败 {p3}）", {
                  p0: progress.completed,
                  p1: progress.total,
                  p2: progress.updated,
                  p3: progress.failed,
                })}
              </span>
            </div>
          )}

          {/* 内置精选规则目录 */}
          {showCatalog && presets && (
            <div
              className="stack-sm"
              style={{
                padding: 14,
                borderRadius: 10,
                border: "1px solid var(--border-subtle)",
                background: "var(--bg-surface-subtle)",
              }}
            >
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between" }}>
                <strong style={{ fontSize: 13.5, display: "inline-flex", alignItems: "center", gap: 6 }}>
                  <BookOpen size={15} />
                  {t("一键订阅权威过滤清单")}
                </strong>
                <button type="button" className="btn btn-ghost btn-sm" onClick={() => setShowCatalog(false)}>
                  <X size={14} />
                </button>
              </div>
              <div className="grid-3">
                {presets.filters.map((preset) => {
                  const alreadyAdded = subscribedUrls.has(preset.url.trim().toLowerCase());
                  return (
                    <article key={preset.id} className="preset-card" style={{ background: "var(--bg-surface)" }}>
                      <div className="preset-card-head">
                        <strong style={{ fontSize: 13 }}>{preset.name}</strong>
                        {preset.recommended && <StatusBadge tone="success">{t("推荐")}</StatusBadge>}
                      </div>
                      <p className="preset-card-desc">{preset.description}</p>
                      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                        <StatusBadge tone="neutral">{preset.category}</StatusBadge>
                        <button
                          type="button"
                          className={`btn btn-sm ${alreadyAdded ? "" : "btn-primary"}`}
                          disabled={alreadyAdded}
                          onClick={() => handleSubscribePreset(preset)}
                        >
                          {alreadyAdded ? t("已订阅") : t("一键添加")}
                        </button>
                      </div>
                    </article>
                  );
                })}
              </div>
            </div>
          )}

          <FilterProxyFields
            layout="inline"
            mode={config.filter_proxy_mode}
            proxyUrl={config.filter_proxy_url}
            cachedSystemProxy={config.filter_system_proxy_url}
            detectedSystemProxy={detectedSystemProxy}
            isDesktop={isDesktop}
            onModeChange={(val: FilterProxyMode) =>
              updateConfig((prev) => ({
                ...prev,
                filter_proxy_mode: val,
                filter_system_proxy_url:
                  val === "system" ? (detectedSystemProxy ?? prev.filter_system_proxy_url) : prev.filter_system_proxy_url,
              }))
            }
            onProxyUrlChange={(url) => updateConfig((prev) => ({ ...prev, filter_proxy_url: url }))}
          />

          <div className="data-table-wrap" id="filters_body">
            <table className="data-table">
              <thead>
                <tr>
                  <th style={{ width: 64 }}>{t("启用")}</th>
                  <th>{t("名称与订阅地址")}</th>
                  <th style={{ width: 135, textAlign: "right" }}>{t("生效规则")}</th>
                  <th style={{ width: 120 }}>{t("上次更新")}</th>
                  <th style={{ width: 110 }}>{t("状态")}</th>
                  <th style={{ width: 168, textAlign: "right" }}>{t("操作")}</th>
                </tr>
              </thead>
              <tbody>
                {config.filters.length === 0 ? (
                  <tr>
                    <td colSpan={6}>
                      <div className="empty-state">
                        <strong>{t("尚未订阅远程黑名单")}</strong>
                        <span>{t("点击右上角“精选规则目录”即可一键添加主流过滤清单。")}</span>
                      </div>
                    </td>
                  </tr>
                ) : (
                  config.filters.map((item, index) => (
                    <tr key={item.id}>
                      <td>
                        <Switch
                          checked={item.enabled}
                          ariaLabel={item.name}
                          onChange={(checked) =>
                            updateConfig((prev) => ({
                              ...prev,
                              filters: prev.filters.map((f) =>
                                f.id === item.id ? { ...f, enabled: checked } : f,
                              ),
                            }))
                          }
                        />
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{item.name}</div>
                        <div
                          className="mono"
                          style={{
                            fontSize: 11.5,
                            color: "var(--text-muted)",
                            wordBreak: "break-all",
                            marginTop: 2,
                          }}
                        >
                          {item.url}
                        </div>
                        {item.last_error && (
                          <div style={{ fontSize: 11.5, color: "var(--danger-text)", marginTop: 3 }}>
                            {item.last_error}
                          </div>
                        )}
                      </td>
                      <td className="tabular-nums" style={{ textAlign: "right" }}>
                        <div style={{ fontWeight: 600 }}>{formatCount(item.block_rule_count)}</div>
                        <div style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
                          {t("放行 {p0}", { p0: formatCount(item.allow_rule_count) })}
                        </div>
                      </td>
                      <td className="tabular-nums" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                        {formatTime(item.last_updated)}
                      </td>
                      <td>
                        {item.last_error ? (
                          <StatusBadge tone="danger">{t("更新失败")}</StatusBadge>
                        ) : !item.enabled ? (
                          <StatusBadge tone="neutral">{t("已停用")}</StatusBadge>
                        ) : item.last_updated ? (
                          <StatusBadge tone="success">{t("已生效")}</StatusBadge>
                        ) : (
                          <StatusBadge tone="warning">{t("待更新")}</StatusBadge>
                        )}
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <div className="btn-group" style={{ justifyContent: "flex-end", gap: 4, flexWrap: "nowrap" }}>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            title={t("上移")}
                            disabled={index === 0}
                            onClick={() => handleMoveFilter(index, -1)}
                          >
                            <ArrowUp size={14} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            title={t("下移")}
                            disabled={index === config.filters.length - 1}
                            onClick={() => handleMoveFilter(index, 1)}
                          >
                            <ArrowDown size={14} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            title={t("更新此清单")}
                            disabled={effectiveUpdatingFilters || configMutationBusy || configSyncRequired || !item.enabled}
                            onClick={() => void handleRunFilterUpdate([item.id])}
                          >
                            <RefreshCw size={14} />
                          </button>
                          <button
                            type="button"
                            className="btn btn-ghost btn-icon"
                            title={t("删除")}
                            onClick={() =>
                              updateConfig((prev) => ({
                                ...prev,
                                filters: prev.filters.filter((f) => f.id !== item.id),
                              }))
                            }
                          >
                            <Trash2 size={14} color="var(--danger)" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* 子页签 2：自定义规则 */}
      {filteringTab === "rules" && (
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("自定义过滤规则")}</h2>
              <p>
                {t("支持 ||domain^ 拦截、@@||domain^ 放行、$important、$badfilter、$dnstype、$denyallow 与 $dnsrewrite。")}
              </p>
            </div>
            <div className="btn-group">
              <div className="search-input-wrap" style={{ minWidth: 220 }}>
                <Search size={14} />
                <input
                  className="text-input"
                  type="search"
                  value={ruleSearch}
                  placeholder={t("查找规则，按 Enter 跳转")}
                  onChange={(e) => setRuleSearch(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleJumpToRuleSearch();
                    }
                  }}
                />
              </div>
            </div>
          </div>

          <div className="toolbar-row">
            <div className="btn-group" style={{ fontSize: 12.5 }}>
              {analysis ? (
                <>
                  <StatusBadge tone="danger">
                    {t("拦截 {p0}", { p0: formatCount(analysis.summary.block_rules) })}
                  </StatusBadge>
                  <StatusBadge tone="success">
                    {t("放行 {p0}", { p0: formatCount(analysis.summary.allow_rules) })}
                  </StatusBadge>
                  {analysis.diagnostics.length > 0 && (
                    <StatusBadge tone="warning">
                      {t("提示 {p0} 条", { p0: analysis.diagnostics.length })}
                    </StatusBadge>
                  )}
                </>
              ) : (
                <span style={{ color: "var(--text-muted)" }}>{t("正在分析规则语法…")}</span>
              )}
            </div>

            <div className="btn-group" style={{ marginLeft: "auto" }}>
              {[
                { label: t("+ 拦截域名"), snippet: "||example.org^" },
                { label: t("+ 放行域名"), snippet: "@@||safe.example.org^" },
                { label: t("+ 强优先级"), snippet: "||ads.example.org^$important" },
              ].map((item) => (
                <button
                  key={item.snippet}
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    updateConfig((prev) => ({
                      ...prev,
                      blacklist: prev.blacklist.trimEnd()
                        ? `${prev.blacklist.trimEnd()}\n${item.snippet}`
                        : item.snippet,
                    }))
                  }
                >
                  {item.label}
                </button>
              ))}
            </div>
          </div>

          <div className="rule-editor-box">
            <pre ref={gutterRef} className="rule-gutter" aria-hidden="true">
              {lineNumbers}
            </pre>
            <textarea
              ref={ruleTextareaRef}
              id="blacklist"
              className="rule-textarea"
              spellCheck={false}
              value={config.blacklist}
              aria-label={t("自定义过滤规则")}
              onScroll={(e) => {
                if (gutterRef.current) {
                  gutterRef.current.scrollTop = e.currentTarget.scrollTop;
                }
              }}
              onChange={(e) => updateConfig((prev) => ({ ...prev, blacklist: e.target.value }))}
            />
          </div>

          {analysis && analysis.diagnostics.length > 0 && (
            <div className="stack-sm">
              <strong style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{t("语法诊断提示")}</strong>
              {analysis.diagnostics.slice(0, 12).map((diag, idx) => (
                <button
                  key={`${diag.line}-${idx}`}
                  type="button"
                  className={`notice-banner ${diag.severity === "error" ? "danger" : "warning"}`}
                  style={{ width: "100%", textAlign: "left" }}
                  onClick={() => jumpToRuleLine(diag.line)}
                >
                  <span>
                    <strong className="mono">{t("第 {p0} 行：", { p0: diag.line })}</strong>
                    {diag.message}
                  </span>
                </button>
              ))}
            </div>
          )}
        </section>
      )}

      {/* 子页签 3：DNS 重写（结构化表格 + 原始文本双视图） */}
      {filteringTab === "rewrites" && (
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("本地 DNS 重写")}</h2>
              <p>{t("优先于黑名单生效；支持精确域名与 *.子域通配，适合内网 NAS、路由器与本地开发域名。")}</p>
            </div>
            <div className="segmented-tabs">
              <button
                type="button"
                className={`segmented-tab${rewriteViewMode === "table" ? " active" : ""}`}
                onClick={() => setRewriteViewMode("table")}
              >
                <Table2 size={14} />
                {t("结构化表格")}
              </button>
              <button
                type="button"
                className={`segmented-tab${rewriteViewMode === "raw" ? " active" : ""}`}
                onClick={() => setRewriteViewMode("raw")}
              >
                <Code2 size={14} />
                {t("原始文本")}
              </button>
            </div>
          </div>

          {rewriteViewMode === "table" ? (
            <div className="stack-md">
              <div className="grid-4" style={{ alignItems: "end" }}>
                <label className="field">
                  <span className="field-label">{t("域名模式")}</span>
                  <input
                    className="text-input mono"
                    value={rwDomain}
                    placeholder="nas.home.arpa 或 *.dev.local"
                    onChange={(e) => setRwDomain(e.target.value)}
                  />
                </label>
                <label className="field">
                  <span className="field-label">{t("目标 IP 或记录")}</span>
                  <input
                    className="text-input mono"
                    value={rwTarget}
                    placeholder="192.168.1.10"
                    onChange={(e) => setRwTarget(e.target.value)}
                  />
                </label>
                <label className="field">
                  <span className="field-label">{t("备注（可选）")}</span>
                  <input
                    className="text-input"
                    value={rwComment}
                    placeholder={t("例如 家用 NAS")}
                    onChange={(e) => setRwComment(e.target.value)}
                  />
                </label>
                <button type="button" className="btn btn-primary" onClick={handleAddRewriteRow}>
                  <Plus size={14} />
                  {t("添加重写")}
                </button>
              </div>

              <div className="data-table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t("域名模式")}</th>
                      <th>{t("重写目标")}</th>
                      <th>{t("备注")}</th>
                      <th style={{ width: 72, textAlign: "right" }}>{t("操作")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rewriteEntries.length === 0 ? (
                      <tr>
                        <td colSpan={4}>
                          <div className="empty-state">
                            <strong>{t("暂无本地 DNS 重写")}</strong>
                            <span>{t("在上方输入域名与内网 IP 即可添加，支持 *.home.arpa 通配匹配。")}</span>
                          </div>
                        </td>
                      </tr>
                    ) : (
                      rewriteEntries.map((entry, idx) => (
                        <tr key={entry.id}>
                          <td className="mono" style={{ fontWeight: 560 }}>{entry.domain}</td>
                          <td className="mono">{entry.target}</td>
                          <td style={{ color: "var(--text-secondary)" }}>{entry.comment || "-"}</td>
                          <td style={{ textAlign: "right" }}>
                            <button
                              type="button"
                              className="btn btn-ghost btn-icon"
                              title={t("删除")}
                              onClick={() =>
                                updateConfig((prev) => ({
                                  ...prev,
                                  dns_rewrites: removeDnsRewriteAt(prev.dns_rewrites, idx),
                                }))
                              }
                            >
                              <Trash2 size={14} color="var(--danger)" />
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          ) : (
            <label className="field">
              <span className="field-label">{t("DNS 重写原始配置")}</span>
              <textarea
                id="dns_rewrites"
                className="text-area mono"
                style={{ minHeight: 200 }}
                value={config.dns_rewrites}
                placeholder={"nas.lan 192.168.1.10\n*.home.lan 192.168.1.1"}
                onChange={(e) => updateConfig((prev) => ({ ...prev, dns_rewrites: e.target.value }))}
              />
            </label>
          )}

          <hr className="panel-divider" />

          <SettingSwitchRow
            id="system_hosts_enabled"
            title={t("合并系统 hosts 文件")}
            description={t("将本机系统 hosts 文件中的映射自动并入本地重写表；上方显式填写的记录优先级更高。")}
            checked={config.system_hosts_enabled}
            onChange={(checked) => updateConfig((prev) => ({ ...prev, system_hosts_enabled: checked }))}
          />
        </section>
      )}

      {/* 添加自定义订阅弹窗 */}
      {addModalOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          onClick={(e) => {
            if (e.target === e.currentTarget) setAddModalOpen(false);
          }}
        >
          <div className="modal-panel" style={{ maxWidth: 460 }}>
            <div className="modal-header">
              <h3>{t("添加自定义远程黑名单")}</h3>
              <button
                type="button"
                className="btn btn-ghost btn-icon"
                aria-label={t("关闭")}
                onClick={() => setAddModalOpen(false)}
              >
                <X size={16} />
              </button>
            </div>
            <div className="modal-body">
              <label className="field">
                <span className="field-label">{t("清单名称")}</span>
                <input
                  className="text-input"
                  value={newName}
                  placeholder={t("例如 OISD Big")}
                  autoFocus
                  onChange={(e) => setNewName(e.target.value)}
                />
              </label>
              <label className="field">
                <span className="field-label">{t("订阅地址（HTTPS）")}</span>
                <input
                  className="text-input mono"
                  value={newUrl}
                  placeholder="https://example.com/blocklist.txt"
                  onChange={(e) => setNewUrl(e.target.value)}
                />
              </label>
            </div>
            <div className="modal-footer">
              <button type="button" className="btn" onClick={() => setAddModalOpen(false)}>
                {t("取消")}
              </button>
              <button type="button" className="btn btn-primary" onClick={handleAddCustomFilter}>
                {t("添加到列表")}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
