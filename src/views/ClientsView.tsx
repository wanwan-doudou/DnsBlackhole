import { Activity, Clock, FileSearch, Plus, RefreshCw, Shield, Users } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getClientInsights } from "../api";
import {
  CLIENT_POLICY_SERVICE_KEYS,
  CLIENT_POLICY_WEEKDAYS,
  expandPolicyWeekdays,
  findClientPolicyGroup,
  findEffectiveClientPolicyRule,
  parseClientPolicyGroups,
  selectedWeekdaysValue,
  upsertClientPolicyGroup,
  upsertClientPolicyRule,
  validateIpOrCidr,
  validatePolicyName,
  type ClientPolicyService,
  type ClientPolicyWeekday,
} from "../client-policy-form";
import { CustomSelect } from "../components/CustomSelect";
import { StatusBadge } from "../components/StatusBadge";
import { SettingSwitchRow } from "../components/Switch";
import { ConfigUnavailablePanel } from "../components/ViewState";
import { formatBytes, formatCount, formatRate } from "../format";
import { useI18n } from "../i18n";
import { useApp } from "../store/AppContext";
import type { ClientInsightItem, ClientInsightsResponse } from "../types";

const SERVICE_LABELS: Record<ClientPolicyService, string> = {
  youtube: "YouTube",
  tiktok: "TikTok",
  instagram: "Instagram",
  facebook: "Facebook",
  x: "X (Twitter)",
  reddit: "Reddit",
  twitch: "Twitch",
  discord: "Discord",
  steam: "Steam",
  epic: "Epic Games",
  roblox: "Roblox",
};

export function ClientsView() {
  const { t } = useI18n();
  const {
    config,
    savedConfig,
    statisticsHours,
    pendingFieldFocus,
    updateConfig,
    openQueryLogsFor,
    openDiagnosticsFor,
    clientEditPrefill,
    clearClientEditPrefill,
    pushToast,
  } = useApp();

  const [insights, setInsights] = useState<ClientInsightsResponse | null>(null);
  const [insightsError, setInsightsError] = useState<string | null>(null);
  const [loadingInsights, setLoadingInsights] = useState(true);
  const insightsSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      insightsSeqRef.current += 1;
    };
  }, []);

  // 策略编排表单状态
  const [target, setTarget] = useState("");
  const [profile, setProfile] = useState("filter");
  const [scheduleEnabled, setScheduleEnabled] = useState(false);
  const [weekdays, setWeekdays] = useState<ClientPolicyWeekday[]>([...CLIENT_POLICY_WEEKDAYS]);
  const [startTime, setStartTime] = useState("20:00");
  const [endTime, setEndTime] = useState("07:00");

  // 自定义组状态
  const [customGroupName, setCustomGroupName] = useState("");
  const [customGroupMode, setCustomGroupMode] = useState<"filter" | "bypass">("filter");
  const [customSafeSearch, setCustomSafeSearch] = useState(false);
  const [customServices, setCustomServices] = useState<ClientPolicyService[]>([]);
  const [showAdvancedSyntax, setShowAdvancedSyntax] = useState(false);

  // 校验或后端报错定位到客户端策略原始语法框时自动展开折叠区域，确保目标节点可聚焦。
  useEffect(() => {
    if (
      pendingFieldFocus?.fieldId === "client_filtering_rules" ||
      pendingFieldFocus?.fieldId === "client_policy_groups"
    ) {
      setShowAdvancedSyntax(true);
    }
  }, [pendingFieldFocus]);

  // 默认统计窗口使用已保存配置口径（与概览一致），且在配置就绪后再发起首次洞察查询。
  const configReady = config !== null && savedConfig !== null;
  const insightsHours = !configReady
    ? null
    : statisticsHours !== undefined
      ? statisticsHours
      : savedConfig.statistics_retention_hours;

  const loadInsights = useCallback(async () => {
    if (insightsHours === null) {
      return;
    }
    const seq = ++insightsSeqRef.current;
    setLoadingInsights(true);
    setInsightsError(null);
    try {
      const data = await getClientInsights(insightsHours, 200);
      if (!mountedRef.current || seq !== insightsSeqRef.current) {
        return;
      }
      setInsights(data);
    } catch (error) {
      if (!mountedRef.current || seq !== insightsSeqRef.current) {
        return;
      }
      setInsightsError(error instanceof Error ? error.message : String(error));
    } finally {
      if (mountedRef.current && seq === insightsSeqRef.current) {
        setLoadingInsights(false);
      }
    }
  }, [insightsHours]);

  useEffect(() => {
    void loadInsights();
  }, [loadInsights]);

  const loadClientIntoForm = useCallback(
    (clientIp: string) => {
      setTarget(clientIp);
      const existing = findEffectiveClientPolicyRule(config?.client_filtering_rules ?? "", clientIp);
      if (existing) {
        setProfile(existing.profile);
        if (existing.schedule) {
          setScheduleEnabled(true);
          setWeekdays(expandPolicyWeekdays(existing.schedule.days));
          setStartTime(existing.schedule.start);
          setEndTime(existing.schedule.end);
        } else {
          setScheduleEnabled(false);
        }
      } else {
        setProfile("filter");
        setScheduleEnabled(false);
      }
    },
    [config?.client_filtering_rules],
  );

  useEffect(() => {
    if (!config || !clientEditPrefill) return;
    loadClientIntoForm(clientEditPrefill.clientIp);
    clearClientEditPrefill();
  }, [clearClientEditPrefill, clientEditPrefill, config, loadClientIntoForm]);

  const customGroups = useMemo(
    () => parseClientPolicyGroups(config?.client_policy_groups ?? ""),
    [config?.client_policy_groups],
  );

  const profileOptions = useMemo(
    () => [
      { value: "filter", label: t("标准过滤") },
      { value: "bypass", label: t("不过滤（放行）") },
      { value: "family", label: t("家庭保护") },
      ...customGroups.map((g) => ({ value: g.name, label: t("自定义组：{p0}", { p0: g.name }) })),
      { value: "__custom__", label: t("新建或编辑自定义组…") },
    ],
    [customGroups, t],
  );

  const weekdayLabels: Record<ClientPolicyWeekday, string> = {
    mon: t("一"),
    tue: t("二"),
    wed: t("三"),
    thu: t("四"),
    fri: t("五"),
    sat: t("六"),
    sun: t("日"),
  };

  if (!config) {
    return (
      <ConfigUnavailablePanel
        title={t("客户端与策略")}
        description={t("统一管理活跃设备识别、单设备过滤与时段计划、家庭安全保护以及网段访问控制。")}
      />
    );
  }

  const handleApplyPolicyDraft = () => {
    const cleanTarget = target.trim();
    if (!validateIpOrCidr(cleanTarget)) {
      pushToast(t("客户端或网段必须是有效的 IP 或 CIDR"), "error");
      return;
    }

    let nextGroups = config.client_policy_groups;
    let resolvedProfile = profile;

    if (profile === "__custom__") {
      const cleanName = customGroupName.trim().toLowerCase();
      if (!validatePolicyName(cleanName) || ["filter", "bypass", "family"].includes(cleanName)) {
        pushToast(t("请输入有效的自定义策略组名称（字母/数字/下划线/短横线，不可与内置组重名）"), "error");
        return;
      }
      try {
        nextGroups = upsertClientPolicyGroup(nextGroups, {
          name: cleanName,
          mode: customGroupMode,
          safeSearch: customSafeSearch,
          services: customServices,
        });
        resolvedProfile = cleanName;
      } catch (error) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
        return;
      }
    }

    try {
      const schedule = scheduleEnabled
        ? {
            days: selectedWeekdaysValue(weekdays),
            start: startTime,
            end: endTime,
          }
        : null;
      const nextRules = upsertClientPolicyRule(config.client_filtering_rules, {
        network: cleanTarget,
        profile: resolvedProfile,
        schedule,
      });
      updateConfig((prev) => ({
        ...prev,
        client_policy_groups: nextGroups,
        client_filtering_rules: nextRules,
      }));
      pushToast(t("策略已应用到草稿，点击底部“保存全部更改”生效"), "success");
    } catch (error) {
      pushToast(error instanceof Error ? error.message : String(error), "error");
    }
  };

  const nameSourceLabel = (src: ClientInsightItem["name_source"]) => {
    switch (src) {
      case "manual":
        return { label: t("手工命名"), tone: "info" as const };
      case "ptr":
        return { label: t("内网 PTR"), tone: "success" as const };
      case "anonymized":
        return { label: t("已匿名网段"), tone: "neutral" as const };
      default:
        return null;
    }
  };

  const policyLabel = (name: string) => {
    if (name === "filter") return t("标准过滤");
    if (name === "bypass") return t("不过滤");
    if (name === "family") return t("家庭保护");
    return name;
  };

  return (
    <div className="workspace-container">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>{t("客户端与策略")}</h1>
          <p>{t("统一管理活跃设备识别、单设备过滤与时段计划、家庭安全保护以及网段访问控制。")}</p>
        </div>
        <div className="page-header-actions">
          <button type="button" className="btn" disabled={loadingInsights} onClick={() => void loadInsights()}>
            <RefreshCw size={14} className={loadingInsights ? "spin" : ""} />
            {t("刷新设备洞察")}
          </button>
        </div>
      </header>

      {/* 活跃客户端聚合洞察表 */}
      <section className="surface-panel">
        <div className="panel-header">
          <div className="panel-header-copy">
            <h2>{t("活跃设备洞察")}</h2>
            <p>
              {t("聚合统计各客户端请求量、拦截率、实际流量与当前生效策略；自动 PTR 名称仅限可信本地反查，不会发往公网。")}
            </p>
          </div>
          <Users size={16} style={{ color: "var(--text-muted)" }} />
        </div>

        {insightsError && (
          <div className="notice-banner danger" style={{ marginBottom: 12 }}>
            <span>{t("读取活跃设备洞察失败：{p0}", { p0: insightsError })}</span>
          </div>
        )}

        <div className="data-table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>{t("客户端")}</th>
                <th>{t("当前策略")}</th>
                <th style={{ textAlign: "right" }}>{t("查询数")}</th>
                <th style={{ textAlign: "right" }}>{t("拦截率")}</th>
                <th style={{ textAlign: "right" }}>{t("流量")}</th>
                <th style={{ width: 244, textAlign: "right" }}>{t("操作")}</th>
              </tr>
            </thead>
            <tbody>
              {!insights || insights.clients.length === 0 ? (
                <tr>
                  <td colSpan={6}>
                    <div className="empty-state">
                      <strong>{loadingInsights && !insights ? t("正在读取活跃设备洞察…") : t("暂无活跃客户端数据")}</strong>
                      <span>
                        {loadingInsights && !insights
                          ? t("正在聚合局域网设备的解析统计与生效策略，请稍候。")
                          : t("当本机或局域网设备通过 DnsBlackhole 解析域名后，设备列表将自动呈现。")}
                      </span>
                    </div>
                  </td>
                </tr>
              ) : (
                insights.clients.map((client) => {
                  const badge = nameSourceLabel(client.name_source);
                  return (
                    <tr key={client.client_ip}>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <strong>{client.display_name}</strong>
                          {badge && <StatusBadge tone={badge.tone}>{badge.label}</StatusBadge>}
                        </div>
                        {client.display_name !== client.client_ip && (
                          <div className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)", marginTop: 2 }}>
                            {client.client_ip}
                          </div>
                        )}
                      </td>
                      <td>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <StatusBadge
                            tone={
                              client.policy_profile === "bypass"
                                ? "warning"
                                : client.policy_profile === "family"
                                  ? "info"
                                  : "success"
                            }
                          >
                            {policyLabel(client.policy_profile)}
                          </StatusBadge>
                          {client.policy_scheduled && (
                            <span title={t("按时段计划生效")} style={{ color: "var(--text-muted)", display: "inline-flex" }}>
                              <Clock size={13} />
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="tabular-nums" style={{ textAlign: "right" }}>
                        {formatCount(client.queries)}
                      </td>
                      <td className="tabular-nums" style={{ textAlign: "right" }}>
                        {formatRate(client.blocked, client.queries)}
                      </td>
                      <td className="tabular-nums" style={{ textAlign: "right" }}>
                        {formatBytes(client.client_bytes)}
                      </td>
                      <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                        <div className="btn-group" style={{ justifyContent: "flex-end", flexWrap: "nowrap" }}>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => openQueryLogsFor({ search: client.client_ip, filter: "all" })}
                          >
                            <FileSearch size={13} />
                            {t("日志")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={client.name_source === "anonymized"}
                            title={
                              client.name_source === "anonymized"
                                ? t("已匿名网段无法模拟单设备 IP 进行诊断")
                                : undefined
                            }
                            onClick={() => openDiagnosticsFor("example.com", "A", client.client_ip)}
                          >
                            <Activity size={13} />
                            {t("诊断")}
                          </button>
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() =>
                              loadClientIntoForm(
                                client.name_source === "anonymized" && client.display_name.includes("/")
                                  ? client.display_name
                                  : client.client_ip,
                              )
                            }
                          >
                            <Shield size={13} />
                            {t("策略")}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* 可视化策略编排器 */}
      <section className="surface-panel">
        <div className="panel-header">
          <div className="panel-header-copy">
            <h2>{t("设备策略与时段计划")}</h2>
            <p>{t("为指定设备或网段分配标准过滤、不过滤、家庭保护或自定义策略组；支持星期与跨午夜时段计划。")}</p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => setShowAdvancedSyntax((prev) => !prev)}
          >
            {showAdvancedSyntax ? t("收起原始规则文本") : t("展开原始规则文本")}
          </button>
        </div>

        <div className="grid-2">
          <label className="field">
            <span className="field-label">{t("客户端 IP 或 CIDR 网段")}</span>
            <input
              className="text-input mono"
              value={target}
              placeholder="192.168.1.50 或 192.168.1.0/24"
              onChange={(e) => setTarget(e.target.value)}
            />
          </label>
          <div className="field">
            <span className="field-label">{t("目标策略组")}</span>
            <CustomSelect
              value={profile}
              options={profileOptions}
              onChange={(val) => {
                setProfile(val);
                const found = findClientPolicyGroup(config.client_policy_groups, val);
                if (found) {
                  setCustomGroupName(found.name);
                  setCustomGroupMode(found.mode);
                  setCustomSafeSearch(found.safeSearch);
                  setCustomServices(found.services);
                }
              }}
            />
          </div>
        </div>

        <SettingSwitchRow
          title={t("仅在指定时段使用此策略")}
          description={t("时段外按其它更通用规则或默认标准过滤处理；结束时间早于开始时间表示跨午夜。")}
          checked={scheduleEnabled}
          onChange={setScheduleEnabled}
        />

        {scheduleEnabled && (
          <div className="grid-3">
            <div className="field">
              <span className="field-label">{t("生效日期")}</span>
              <div className="chip-list">
                {CLIENT_POLICY_WEEKDAYS.map((day) => {
                  const selected = weekdays.includes(day);
                  return (
                    <button
                      key={day}
                      type="button"
                      className={`chip-btn${selected ? " selected" : ""}`}
                      onClick={() =>
                        setWeekdays((prev) =>
                          prev.includes(day) ? prev.filter((item) => item !== day) : [...prev, day],
                        )
                      }
                    >
                      {weekdayLabels[day]}
                    </button>
                  );
                })}
              </div>
            </div>
            <label className="field">
              <span className="field-label">{t("开始时间")}</span>
              <input className="text-input tabular-nums" type="time" value={startTime} onChange={(e) => setStartTime(e.target.value)} />
            </label>
            <label className="field">
              <span className="field-label">{t("结束时间")}</span>
              <input className="text-input tabular-nums" type="time" value={endTime} onChange={(e) => setEndTime(e.target.value)} />
            </label>
          </div>
        )}

        {profile === "__custom__" && (
          <div className="stack-sm" style={{ padding: 14, borderRadius: 10, border: "1px solid var(--border-subtle)", background: "var(--bg-surface-subtle)" }}>
            <div className="grid-2">
              <label className="field">
                <span className="field-label">{t("自定义组名称")}</span>
                <input
                  className="text-input mono"
                  value={customGroupName}
                  placeholder="study"
                  onChange={(e) => setCustomGroupName(e.target.value)}
                />
              </label>
              <div className="field">
                <span className="field-label">{t("过滤模式")}</span>
                <CustomSelect
                  value={customGroupMode}
                  options={[
                    { value: "filter", label: t("标准过滤") },
                    { value: "bypass", label: t("不过滤") },
                  ]}
                  onChange={setCustomGroupMode}
                />
              </div>
            </div>
            <SettingSwitchRow
              title={t("启用安全搜索")}
              description={t("对 Google、Bing、DuckDuckGo 与 YouTube 返回安全模式重定向。")}
              checked={customSafeSearch}
              onChange={setCustomSafeSearch}
            />
            <div className="field">
              <span className="field-label">{t("需要拦截的常用服务")}</span>
              <div className="chip-list">
                {CLIENT_POLICY_SERVICE_KEYS.map((key) => {
                  const selected = customServices.includes(key);
                  return (
                    <button
                      key={key}
                      type="button"
                      className={`chip-btn${selected ? " selected" : ""}`}
                      onClick={() =>
                        setCustomServices((prev) =>
                          prev.includes(key) ? prev.filter((item) => item !== key) : [...prev, key],
                        )
                      }
                    >
                      {SERVICE_LABELS[key]}
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        )}

        <div className="btn-group">
          <button type="button" className="btn btn-primary" onClick={handleApplyPolicyDraft}>
            <Plus size={14} />
            {t("应用到策略草稿")}
          </button>
        </div>

        {showAdvancedSyntax && (
          <div className="grid-2" style={{ paddingTop: 6 }}>
            <label className="field">
              <span className="field-label">{t("客户端过滤策略（原始语法）")}</span>
              <textarea
                id="client_filtering_rules"
                className="text-area mono"
                value={config.client_filtering_rules}
                placeholder={"192.168.1.50 => family @ mon-fri 20:00-07:00\n192.168.1.0/24 => filter"}
                onChange={(e) =>
                  updateConfig((prev) => ({ ...prev, client_filtering_rules: e.target.value }))
                }
              />
            </label>
            <label className="field">
              <span className="field-label">{t("自定义策略组（原始语法）")}</span>
              <textarea
                id="client_policy_groups"
                className="text-area mono"
                value={config.client_policy_groups}
                placeholder="study => filter, safe_search, block:youtube|tiktok"
                onChange={(e) =>
                  updateConfig((prev) => ({ ...prev, client_policy_groups: e.target.value }))
                }
              />
            </label>
          </div>
        )}
      </section>

      {/* 家庭组配置与访问控制 */}
      <div className="grid-2">
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("内置家庭保护组")}</h2>
              <p>{t("适用于分配到“家庭保护”策略的设备或儿童终端。")}</p>
            </div>
          </div>

          <SettingSwitchRow
            title={t("家庭组启用安全搜索")}
            description={t("为 Google、Bing、DuckDuckGo 和 YouTube 强制返回安全搜索重定向。")}
            checked={config.family_safe_search}
            onChange={(checked) => updateConfig((prev) => ({ ...prev, family_safe_search: checked }))}
          />

          <div className="field">
            <span className="field-label">{t("家庭组拦截服务")}</span>
            <div className="chip-list">
              {CLIENT_POLICY_SERVICE_KEYS.map((service) => {
                const currentSet = new Set(
                  config.family_blocked_services
                    .split(/[\s,]+/)
                    .map((item) => item.trim().toLowerCase())
                    .filter(Boolean),
                );
                const selected = currentSet.has(service);
                return (
                  <button
                    key={service}
                    type="button"
                    className={`chip-btn${selected ? " selected" : ""}`}
                    onClick={() => {
                      if (selected) {
                        currentSet.delete(service);
                      } else {
                        currentSet.add(service);
                      }
                      updateConfig((prev) => ({
                        ...prev,
                        family_blocked_services: [...currentSet].sort().join(", "),
                      }));
                    }}
                  >
                    {SERVICE_LABELS[service]}
                  </button>
                );
              })}
            </div>
          </div>

          <label className="field">
            <span className="field-label">{t("客户端名称映射")}</span>
            <textarea
              id="client_names"
              className="text-area mono"
              value={config.client_names}
              placeholder={t("192.168.1.23 客厅电视")}
              onChange={(e) => updateConfig((prev) => ({ ...prev, client_names: e.target.value }))}
            />
            <span className="field-help">{t("每行一条“IP 名称”，手工名称优先级高于自动内网 PTR。")}</span>
          </label>
        </section>

        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("客户端访问控制")}</h2>
              <p>{t("限制允许使用本 DNS 服务的 IP 或网段，避免意外暴露为开放递归 DNS。")}</p>
            </div>
          </div>

          <label className="field">
            <span className="field-label">{t("允许客户端")}</span>
            <textarea
              id="allowed_clients"
              className="text-area mono"
              value={config.allowed_clients}
              onChange={(e) => updateConfig((prev) => ({ ...prev, allowed_clients: e.target.value }))}
            />
            <span className="field-help">{t("每行一个 IP 或 CIDR。留空时允许所有未被拒绝的客户端。")}</span>
          </label>

          <label className="field">
            <span className="field-label">{t("拒绝客户端")}</span>
            <textarea
              id="blocked_clients"
              className="text-area mono"
              value={config.blocked_clients}
              onChange={(e) => updateConfig((prev) => ({ ...prev, blocked_clients: e.target.value }))}
            />
            <span className="field-help">{t("每行一个 IP 或 CIDR。拒绝列表优先于允许列表。")}</span>
          </label>
        </section>
      </div>
    </div>
  );
}
