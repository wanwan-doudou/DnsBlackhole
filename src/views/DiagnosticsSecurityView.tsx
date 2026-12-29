import {
  Activity,
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Play,
  ShieldAlert,
  ShieldCheck,
  SkipForward,
  Trash2,
  TriangleAlert,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  changeWebAdminPassword,
  clearSecurityEvents,
  diagnoseDns,
} from "../api";
import { CustomSelect } from "../components/CustomSelect";
import { FilterProxyFields } from "../components/FilterProxyFields";
import { StatusBadge } from "../components/StatusBadge";
import { SettingSwitchRow } from "../components/Switch";
import { ConfigUnavailablePanel } from "../components/ViewState";
import { formatCount, formatElapsedMs, formatTime } from "../format";
import { useI18n } from "../i18n";
import { passwordIssue } from "../login";
import { dnsQueryTypeLabel } from "../query-log-render";
import { useApp } from "../store/AppContext";
import type { DiagnosticStepStatus, EnhancedDnsDiagnosticReport } from "../types";

const RECORD_TYPES = ["A", "AAAA", "CNAME", "HTTPS", "MX", "NS", "PTR", "SOA", "SRV", "SVCB", "TXT"] as const;

export function DiagnosticsSecurityView() {
  const { t } = useI18n();
  const {
    isDesktop,
    config,
    status,
    diagnosticsTab,
    diagnosticPrefill,
    clearDiagnosticPrefill,
    detectedSystemProxy,
    getSessionGeneration,
    navigate,
    updateConfig,
    refreshStatusOnly,
    confirmAction,
    pushToast,
  } = useApp();

  // 诊断器状态
  const [domain, setDomain] = useState("example.com");
  const [queryType, setQueryType] = useState<string>("A");
  const [clientIp, setClientIp] = useState("");
  const [mode, setMode] = useState<"preview" | "resolve">("resolve");
  const [probeAllUpstreams, setProbeAllUpstreams] = useState(false);
  const [runningDiag, setRunningDiag] = useState(false);
  const [report, setReport] = useState<EnhancedDnsDiagnosticReport | null>(null);

  // Web 密码修改表单
  const [curPwd, setCurPwd] = useState("");
  const [newPwd, setNewPwd] = useState("");
  const [confirmPwd, setConfirmPwd] = useState("");
  const [pwdBusy, setPwdBusy] = useState(false);

  const diagSeqRef = useRef(0);
  const runningDiagRef = useRef(false);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      diagSeqRef.current += 1;
      runningDiagRef.current = false;
    };
  }, []);

  const runTrace = useCallback(
    async (
      targetDomain = domain,
      targetType = queryType,
      targetClient = clientIp,
      targetMode = mode,
      targetProbe = probeAllUpstreams,
      forceReplace = false,
    ) => {
      if (runningDiagRef.current && !forceReplace) return;
      const cleanDomain = targetDomain.trim();
      if (!cleanDomain) {
        pushToast(t("请输入需要诊断的域名或 IP（PTR 反查）"), "error");
        return;
      }
      const sessionGen = getSessionGeneration();
      const seq = ++diagSeqRef.current;
      runningDiagRef.current = true;
      setRunningDiag(true);
      try {
        const result = await diagnoseDns({
          domain: cleanDomain,
          queryType: targetType,
          clientIp: targetClient.trim() || null,
          mode: targetMode,
          probeAllUpstreams: targetMode === "preview" ? false : targetProbe,
        });
        if (mountedRef.current && seq === diagSeqRef.current && sessionGen === getSessionGeneration()) {
          setReport(result);
        }
      } catch (error) {
        // 绝不静默降级到旧接口，避免“零上游发包”预览模式意外将私网域名发往公网上游。
        if (mountedRef.current && seq === diagSeqRef.current && sessionGen === getSessionGeneration()) {
          pushToast(error instanceof Error ? error.message : String(error), "error");
        }
      } finally {
        if (mountedRef.current && seq === diagSeqRef.current) {
          runningDiagRef.current = false;
          setRunningDiag(false);
        }
      }
    },
    [clientIp, domain, getSessionGeneration, mode, probeAllUpstreams, pushToast, queryType, t],
  );

  useEffect(() => {
    if (!diagnosticPrefill || diagnosticsTab !== "trace") return;
    const prefill = diagnosticPrefill;
    clearDiagnosticPrefill();
    setDomain(prefill.domain);
    const requestedType = prefill.queryType ?? "A";
    const validType = (RECORD_TYPES as readonly string[]).includes(requestedType)
      ? requestedType
      : "A";
    if (requestedType && validType !== requestedType) {
      pushToast(t("记录类型 {p0} 暂不支持直接诊断，已切换为 A", { p0: requestedType }), "info");
    }
    setQueryType(validType);
    setClientIp(prefill.clientIp ?? "");
    setMode("resolve");
    // 诊断运行中到达的新预填直接替换旧任务，确保表单内容与最终诊断结果一致。
    void runTrace(prefill.domain, validType, prefill.clientIp ?? "", "resolve", false, true);
  }, [clearDiagnosticPrefill, diagnosticPrefill, diagnosticsTab, pushToast, runTrace, t]);

  const handleClearSecurityEvents = async () => {
    const sessionGen = getSessionGeneration();
    const ok = await confirmAction({
      title: t("清除安全事件"),
      message: t("将删除全部已持久化的安全事件历史，不影响查询日志与统计数据。"),
      confirmLabel: t("确认清除"),
      danger: true,
    });
    if (!ok || sessionGen !== getSessionGeneration()) return;
    try {
      await clearSecurityEvents();
      if (sessionGen !== getSessionGeneration()) return;
      await refreshStatusOnly(true);
      if (sessionGen !== getSessionGeneration()) return;
      pushToast(t("安全事件历史已清除"), "success");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    }
  };

  const handleChangeWebPassword = async (event: React.FormEvent) => {
    event.preventDefault();
    const issue = passwordIssue(newPwd, confirmPwd);
    if (issue) {
      pushToast(issue, "error");
      return;
    }
    const sessionGen = getSessionGeneration();
    setPwdBusy(true);
    try {
      await changeWebAdminPassword(curPwd, newPwd);
      if (sessionGen !== getSessionGeneration()) return;
      setCurPwd("");
      setNewPwd("");
      setConfirmPwd("");
      pushToast(t("管理密码已更新，其它设备上的会话已失效"), "success");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === getSessionGeneration()) {
        setPwdBusy(false);
      }
    }
  };

  const stepIcon = (st: DiagnosticStepStatus) => {
    switch (st) {
      case "pass":
      case "match":
        return <CheckCircle2 size={16} color="var(--success)" />;
      case "block":
      case "error":
        return <AlertCircle size={16} color="var(--danger)" />;
      case "warn":
        return <TriangleAlert size={16} color="var(--warning)" />;
      default:
        return <SkipForward size={15} color="var(--text-muted)" />;
    }
  };

  const stats = status?.stats;

  return (
    <div className="workspace-container">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>{t("诊断与安全")}</h1>
          <p>{t("执行全链路分步 DNS 诊断，排查规则命中、分流路由与缓存行为，并审计查询与响应安全事件。")}</p>
        </div>
        <div className="segmented-tabs" role="tablist" aria-label={t("诊断与安全分类")}>
          <button
            type="button"
            role="tab"
            aria-selected={diagnosticsTab === "trace"}
            className={`segmented-tab${diagnosticsTab === "trace" ? " active" : ""}`}
            onClick={() => navigate("diagnostics", { diagnosticsTab: "trace" })}
          >
            <Activity size={14} />
            {t("DNS 全链路诊断")}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={diagnosticsTab === "security"}
            className={`segmented-tab${diagnosticsTab === "security" ? " active" : ""}`}
            onClick={() => navigate("diagnostics", { diagnosticsTab: "security" })}
          >
            <ShieldCheck size={14} />
            {t("安全防护与事件")}
          </button>
        </div>
      </header>

      {/* 子页签 1：全链路 DNS 诊断 */}
      {diagnosticsTab === "trace" && (
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("全链路 DNS 诊断器")}</h2>
              <p>
                {t("支持 11 种记录类型（PTR 可直接输入 IP）；按真实解析顺序展示访问控制、重写、策略、规则、分流、缓存与上游响应。")}
              </p>
            </div>
            <button
              type="button"
              className="btn btn-primary"
              disabled={runningDiag}
              onClick={() => void runTrace()}
            >
              <Play size={14} />
              {runningDiag ? t("正在诊断…") : t("开始诊断")}
            </button>
          </div>

          <div className="grid-4" style={{ alignItems: "end" }}>
            <label className="field" style={{ gridColumn: "span 2" }}>
              <span className="field-label">{t("测试域名或反查 IP")}</span>
              <input
                className="text-input mono"
                value={domain}
                placeholder="example.com 或 192.168.1.1"
                onChange={(e) => setDomain(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void runTrace();
                  }
                }}
              />
            </label>

            <div className="field">
              <span className="field-label">{t("记录类型")}</span>
              <CustomSelect
                value={queryType}
                options={RECORD_TYPES.map((rt) => ({ value: rt, label: rt }))}
                onChange={setQueryType}
              />
            </div>

            <label className="field">
              <span className="field-label">{t("模拟客户端 IP（可选）")}</span>
              <input
                className="text-input mono"
                value={clientIp}
                placeholder="192.168.1.50"
                onChange={(e) => setClientIp(e.target.value)}
              />
            </label>
          </div>

          <div className="toolbar-row">
            <div className="segmented-tabs">
              <button
                type="button"
                className={`segmented-tab${mode === "resolve" ? " active" : ""}`}
                onClick={() => setMode("resolve")}
              >
                {t("完整解析追踪（Resolve）")}
              </button>
              <button
                type="button"
                className={`segmented-tab${mode === "preview" ? " active" : ""}`}
                onClick={() => setMode("preview")}
              >
                {t("仅本地决策预览（零上游发包）")}
              </button>
            </div>

            <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12.5, color: "var(--text-secondary)", marginLeft: "auto" }}>
              <input
                type="checkbox"
                checked={probeAllUpstreams}
                disabled={mode === "preview"}
                onChange={(e) => setProbeAllUpstreams(e.target.checked)}
              />
              {t("同时对所有候选上游进行连通性测速")}
            </label>
          </div>

          {!report ? (
            <div className="empty-state">
              <strong>{t("尚未运行诊断")}</strong>
              <span>{t("输入任意域名并点击“开始诊断”；测试结果不会修改配置，也不会污染查询日志。")}</span>
            </div>
          ) : (
            <div className="stack-md">
              {/* 结论摘要 */}
              <div
                className={`notice-banner ${
                  report.final_status === "blocked" || report.final_status === "failed" || report.final_status === "refused"
                    ? "danger"
                    : report.final_status === "rewrite" || report.final_status === "paused" || report.final_status === "stopped"
                      ? "warning"
                      : "success"
                }`}
              >
                <div className="stack-sm" style={{ gap: 4 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                    <strong className="mono">{report.normalized_domain}</strong>
                    <StatusBadge tone="neutral">{report.query_type}</StatusBadge>
                    <StatusBadge tone="info">{t("缓存：{p0}", { p0: report.cache_status })}</StatusBadge>
                    {report.authenticated_data && <StatusBadge tone="success">DNSSEC AD</StatusBadge>}
                  </div>
                  <span>{report.final_detail}</span>
                </div>
              </div>

              {/* 分步流水线 */}
              <div className="diag-timeline">
                {report.steps.map((step, index) => (
                  <div key={`${step.stage}-${index}`} className={`diag-step ${step.status}`}>
                    <span style={{ marginTop: 2 }}>{stepIcon(step.status)}</span>
                    <div className="stack-sm" style={{ gap: 2 }}>
                      <strong style={{ fontSize: 13 }}>{step.title}</strong>
                      <span style={{ fontSize: 12.5, color: "var(--text-secondary)" }}>{step.detail}</span>
                    </div>
                    <span className="tabular-nums" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                      {step.duration_ms !== null ? formatElapsedMs(step.duration_ms) : ""}
                    </span>
                  </div>
                ))}
              </div>

              {/* 返回记录 */}
              {report.answers.length > 0 && (
                <div className="stack-sm">
                  <h3 style={{ fontSize: 13.5 }}>{t("解析应答记录")}</h3>
                  <div className="data-table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th style={{ width: 90 }}>{t("类型")}</th>
                          <th>{t("记录值")}</th>
                          <th style={{ width: 96, textAlign: "right" }}>TTL</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.answers.map((ans, idx) => (
                          <tr key={`${ans.record_type}-${ans.value}-${idx}`}>
                            <td><StatusBadge tone="neutral">{dnsQueryTypeLabel(ans.record_type)}</StatusBadge></td>
                            <td className="mono" style={{ wordBreak: "break-all" }}>{ans.value}</td>
                            <td className="tabular-nums" style={{ textAlign: "right" }}>{ans.ttl} s</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              {/* 上游测速明细 */}
              {report.upstreams.length > 0 && (
                <div className="stack-sm">
                  <h3 style={{ fontSize: 13.5 }}>{t("上游响应明细")}</h3>
                  <div className="data-table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>{t("上游服务器")}</th>
                          <th style={{ width: 96 }}>{t("结果")}</th>
                          <th style={{ width: 96, textAlign: "right" }}>{t("延迟")}</th>
                          <th>{t("详情")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {report.upstreams.map((up) => (
                          <tr key={up.upstream}>
                            <td className="mono">{up.upstream}</td>
                            <td>
                              <StatusBadge tone={up.success ? "success" : "danger"}>
                                {up.success ? t("成功") : t("失败")}
                              </StatusBadge>
                            </td>
                            <td className="tabular-nums" style={{ textAlign: "right" }}>
                              {up.latency_ms !== null ? formatElapsedMs(up.latency_ms) : "-"}
                            </td>
                            <td className="mono" style={{ fontSize: 12, color: "var(--text-secondary)" }}>
                              {up.error
                                ? up.error
                                : up.answers.map((a) => a.value).join(", ") || t("空应答")}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* 子页签 2：安全防护与事件审计 */}
      {diagnosticsTab === "security" && !config && <ConfigUnavailablePanel compact />}
      {diagnosticsTab === "security" && config && (
        <div className="stack-md">
          {!isDesktop && (
            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("Web 管理认证")}</h2>
                  <p>{t("修改 Web 管理后台登录密码与会话超时策略。")}</p>
                </div>
                <KeyRound size={16} style={{ color: "var(--text-muted)" }} />
              </div>

              <form className="grid-4" style={{ alignItems: "end" }} onSubmit={(e) => void handleChangeWebPassword(e)}>
                <label className="field">
                  <span className="field-label">{t("当前密码")}</span>
                  <input className="text-input" type="password" value={curPwd} onChange={(e) => setCurPwd(e.target.value)} required />
                </label>
                <label className="field">
                  <span className="field-label">{t("新密码")}</span>
                  <input className="text-input" type="password" value={newPwd} onChange={(e) => setNewPwd(e.target.value)} required />
                </label>
                <label className="field">
                  <span className="field-label">{t("确认新密码")}</span>
                  <input className="text-input" type="password" value={confirmPwd} onChange={(e) => setConfirmPwd(e.target.value)} required />
                </label>
                <button type="submit" className="btn btn-primary" disabled={pwdBusy}>
                  {pwdBusy ? t("提交中…") : t("修改密码")}
                </button>
              </form>

              <div className="grid-2" style={{ paddingTop: 6 }}>
                <div className="field">
                  <span className="field-label">{t("会话空闲超时")}</span>
                  <CustomSelect
                    value={String(config.web_admin_session_idle_minutes)}
                    options={[
                      { value: "15", label: t("15 分钟") },
                      { value: "30", label: t("30 分钟") },
                      { value: "60", label: t("1 小时") },
                      { value: "240", label: t("4 小时") },
                      { value: "720", label: t("12 小时") },
                    ]}
                    onChange={(val) =>
                      updateConfig((prev) => ({ ...prev, web_admin_session_idle_minutes: Number(val) }))
                    }
                  />
                </div>
                <SettingSwitchRow
                  id="web_admin_secure_cookie"
                  title={t("会话 Cookie 要求 HTTPS")}
                  description={t("仅在通过反向代理启用 HTTPS 访问管理后台时开启。")}
                  checked={config.web_admin_secure_cookie}
                  onChange={(checked) => updateConfig((prev) => ({ ...prev, web_admin_secure_cookie: checked }))}
                />
              </div>
            </section>
          )}

          <div className="grid-2">
            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("响应与查询安全防护")}</h2>
                  <p>{t("防范 DNS 重绑定攻击、CNAME 伪装追踪、DNS 放大与内网拓扑泄漏。")}</p>
                </div>
              </div>

              <SettingSwitchRow
                id="rebinding_protection_enabled"
                title="DNS Rebinding Protection"
                description={t("公网域名返回私有或回环地址时自动拦截；域名分流上游自动视为可信。")}
                checked={config.rebinding_protection_enabled}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, rebinding_protection_enabled: checked }))}
              />

              <SettingSwitchRow
                id="cname_cloaking_enabled"
                title={t("CNAME cloaking 检测")}
                description={t("解析上游返回的 CNAME 目标链并复检过滤规则，拦截隐藏的首方追踪别名。")}
                checked={config.cname_cloaking_enabled}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, cname_cloaking_enabled: checked }))}
              />

              <SettingSwitchRow
                id="private_reverse_dns_enabled"
                title={t("私有地址反查不出网")}
                description={t("私有/回环网段的反向解析直接在本地返回 NXDOMAIN，避免内网信息泄漏到公共 DNS。")}
                checked={config.private_reverse_dns_enabled}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, private_reverse_dns_enabled: checked }))}
              />

              <SettingSwitchRow
                id="refuse_any"
                title={t("拒绝 ANY 查询")}
                description={t("减少 DNS 放大攻击面，建议保持开启。")}
                checked={config.refuse_any}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, refuse_any: checked }))}
              />

              <div className="grid-2">
                <label className="field">
                  <span className="field-label">{t("每客户端每秒限速")}</span>
                  <input
                    id="rate_limit_per_second"
                    className="text-input tabular-nums"
                    type="number"
                    min={0}
                    max={100000}
                    value={config.rate_limit_per_second}
                    onChange={(e) =>
                      updateConfig((prev) => ({ ...prev, rate_limit_per_second: Number(e.target.value) || 0 }))
                    }
                  />
                  <span className="field-help">{t("0 表示不限速；默认 2000 足以承载家庭路由器汇聚流量。")}</span>
                </label>

                <label className="field">
                  <span className="field-label">{t("Rebinding 可信域名")}</span>
                  <textarea
                    id="rebinding_allowed_domains"
                    className="text-area mono"
                    style={{ minHeight: 72 }}
                    value={config.rebinding_allowed_domains}
                    placeholder={"home.arpa\nrouter.example.com"}
                    onChange={(e) => updateConfig((prev) => ({ ...prev, rebinding_allowed_domains: e.target.value }))}
                  />
                </label>
              </div>
            </section>

            <section className="surface-panel">
              <div className="panel-header">
                <div className="panel-header-copy">
                  <h2>{t("过滤器下载安全与代理")}</h2>
                  <p>{t("限制远程黑名单体积与重定向风险，自动感知 Windows/macOS 系统代理。")}</p>
                </div>
              </div>

              <label className="field">
                <span className="field-label">{t("单个过滤器最大大小（MB）")}</span>
                <input
                  id="filter_max_size_mb"
                  className="text-input tabular-nums"
                  type="number"
                  min={1}
                  max={256}
                  value={config.filter_max_size_mb}
                  onChange={(e) =>
                    updateConfig((prev) => ({ ...prev, filter_max_size_mb: Number(e.target.value) || 32 }))
                  }
                />
              </label>

              <FilterProxyFields
                layout="stack"
                mode={config.filter_proxy_mode}
                proxyUrl={config.filter_proxy_url}
                cachedSystemProxy={config.filter_system_proxy_url}
                detectedSystemProxy={detectedSystemProxy}
                isDesktop={isDesktop}
                onModeChange={(val) =>
                  updateConfig((prev) => ({
                    ...prev,
                    filter_proxy_mode: val,
                    filter_system_proxy_url:
                      val === "system" ? (detectedSystemProxy ?? prev.filter_system_proxy_url) : prev.filter_system_proxy_url,
                  }))
                }
                onProxyUrlChange={(url) => updateConfig((prev) => ({ ...prev, filter_proxy_url: url }))}
              />

              <SettingSwitchRow
                id="allow_insecure_http"
                title={t("允许不安全 HTTP")}
                description={t("允许 HTTP 过滤清单订阅与 HTTP DoH；仅建议在可信内网临时开启。")}
                checked={config.allow_insecure_http}
                onChange={(checked) => updateConfig((prev) => ({ ...prev, allow_insecure_http: checked }))}
              />

              <hr className="panel-divider" />

              <div className="stack-sm">
                <strong style={{ fontSize: 13 }}>{t("内部容量保护指标")}</strong>
                <div className="grid-2">
                  {[
                    { label: t("工作队列丢弃"), value: stats?.worker_queue_dropped_total ?? 0 },
                    { label: t("持久化队列丢弃"), value: stats?.persistence_queue_dropped_total ?? 0 },
                    { label: t("上游任务池降级"), value: stats?.upstream_task_queue_rejected_total ?? 0 },
                    { label: t("TCP 连接拒绝"), value: stats?.tcp_connection_rejected_total ?? 0 },
                  ].map((item) => (
                    <div
                      key={item.label}
                      style={{
                        display: "flex",
                        justifyContent: "space-between",
                        padding: "7px 10px",
                        borderRadius: 8,
                        background: "var(--bg-surface-subtle)",
                        border: "1px solid var(--border-subtle)",
                        fontSize: 12.5,
                      }}
                    >
                      <span style={{ color: "var(--text-secondary)" }}>{item.label}</span>
                      <strong className="tabular-nums" style={{ color: item.value > 0 ? "var(--danger)" : "var(--text-primary)" }}>
                        {formatCount(item.value)}
                      </strong>
                    </div>
                  ))}
                </div>
              </div>
            </section>
          </div>

          {/* 安全事件审计 */}
          <section className="surface-panel">
            <div className="panel-header">
              <div className="panel-header-copy">
                <h2>{t("安全事件审计")}</h2>
                <p>{t("持久化记录访问拒绝、限速、无效请求、Rebinding/CNAME 拦截及认证事件。")}</p>
              </div>
              <div className="btn-group">
                <div style={{ width: 148 }}>
                  <CustomSelect
                    value={String(config.security_event_retention_hours)}
                    options={[
                      { value: "24", label: t("保留 24 小时") },
                      { value: "168", label: t("保留 7 天") },
                      { value: "720", label: t("保留 30 天") },
                      { value: "2160", label: t("保留 90 天") },
                      { value: "8760", label: t("保留 365 天") },
                    ]}
                    onChange={(val) =>
                      updateConfig((prev) => ({ ...prev, security_event_retention_hours: Number(val) }))
                    }
                  />
                </div>
                <button type="button" className="btn btn-danger" onClick={() => void handleClearSecurityEvents()}>
                  <Trash2 size={14} />
                  {t("清除安全事件")}
                </button>
              </div>
            </div>

            <div className="grid-4">
              {[
                { label: t("访问拒绝"), val: stats?.access_denied_total ?? 0 },
                { label: t("限速触发"), val: stats?.rate_limited_total ?? 0 },
                { label: t("Rebinding 拦截"), val: stats?.rebinding_blocked_total ?? 0 },
                { label: t("CNAME cloaking 拦截"), val: stats?.cname_cloaking_blocked_total ?? 0 },
              ].map((item) => (
                <div key={item.label} className="kpi-card" style={{ padding: "12px 14px" }}>
                  <div className="kpi-label">
                    <span>{item.label}</span>
                    <ShieldAlert size={13} />
                  </div>
                  <strong className="kpi-value" style={{ fontSize: 20 }}>{formatCount(item.val)}</strong>
                </div>
              ))}
            </div>

            <div className="data-table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: 132 }}>{t("最近发生")}</th>
                    <th style={{ width: 160 }}>{t("来源客户端")}</th>
                    <th>{t("事件类型与原因")}</th>
                    <th style={{ width: 84, textAlign: "right" }}>{t("次数")}</th>
                  </tr>
                </thead>
                <tbody>
                  {!stats?.security_events || stats.security_events.length === 0 ? (
                    <tr>
                      <td colSpan={4}>
                        <div className="empty-state">
                          <strong>{t("暂无安全事件")}</strong>
                          <span>{t("当前没有异常访问拒绝、限速触发或认证失败记录。")}</span>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    stats.security_events.map((ev, idx) => (
                      <tr key={`${ev.event_type}-${ev.client_ip}-${idx}`}>
                        <td className="tabular-nums">{formatTime(ev.last_seen_at)}</td>
                        <td className="mono">{ev.client_ip}</td>
                        <td>
                          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                            <StatusBadge tone="warning">{ev.event_type}</StatusBadge>
                            <span style={{ color: "var(--text-secondary)" }}>{ev.reason}</span>
                          </div>
                        </td>
                        <td className="tabular-nums" style={{ textAlign: "right", fontWeight: 600 }}>
                          {formatCount(ev.count)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
