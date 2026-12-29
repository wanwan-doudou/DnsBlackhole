import { Eraser, Plus, Sparkles, X } from "lucide-react";
import { useState } from "react";
import { StatusBadge } from "../components/StatusBadge";
import { SettingSwitchRow } from "../components/Switch";
import { ConfigUnavailablePanel } from "../components/ViewState";
import { formatBytes, formatCount, formatRate } from "../format";
import { useI18n } from "../i18n";
import { useApp } from "../store/AppContext";
import type { BlockingMode, UpstreamMode, UpstreamPresetItem } from "../types";

export function DnsEngineView() {
  const { t } = useI18n();
  const { config, status, presets, updateConfig, handleClearDnsCache, canControlRuntime, pushToast } = useApp();
  const [showPresets, setShowPresets] = useState(false);

  if (!config) {
    return (
      <ConfigUnavailablePanel
        title={t("DNS 引擎")}
        description={t("配置加密上游解析器（DoH/DoT/DoQ）、双栈监听地址、域名与客户端分流路由、拦截响应方式及内存缓存。")}
      />
    );
  }

  const stats = status?.stats;
  const hits = stats?.runtime_cache_hits ?? stats?.cache_hits ?? 0;
  const misses = stats?.runtime_cache_misses ?? stats?.cache_misses ?? 0;

  const existingUpstreams = new Set(
    config.upstream_dns
      .split(/\r?\n/)
      .map((line) => line.trim().toLowerCase())
      .filter(Boolean),
  );

  const handleAddUpstreamPreset = (preset: UpstreamPresetItem) => {
    if (existingUpstreams.has(preset.address.toLowerCase())) {
      pushToast(t("该上游已在列表中"), "info");
      return;
    }
    updateConfig((prev) => {
      const nextUpstreams = prev.upstream_dns.trimEnd()
        ? `${prev.upstream_dns.trimEnd()}\n${preset.address}`
        : preset.address;
      const bootstrapLines = prev.bootstrap_dns
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      for (const ip of preset.bootstrap) {
        if (!bootstrapLines.includes(ip)) {
          bootstrapLines.push(ip);
        }
      }
      return {
        ...prev,
        upstream_dns: nextUpstreams,
        bootstrap_dns: bootstrapLines.join("\n"),
      };
    });
    pushToast(t("已添加 {p0} 及对应 Bootstrap DNS 到草稿", { p0: preset.name }), "success");
  };

  return (
    <div className="workspace-container">
      <header className="page-header">
        <div className="page-header-copy">
          <h1>{t("DNS 引擎")}</h1>
          <p>{t("配置加密上游解析器（DoH/DoT/DoQ）、双栈监听地址、域名与客户端分流路由、拦截响应方式及内存缓存。")}</p>
        </div>
      </header>

      {/* 上游 DNS 与策略 */}
      <section className="surface-panel">
        <div className="panel-header">
          <div className="panel-header-copy">
            <h2>{t("上游 DNS 服务器")}</h2>
            <p>{t("支持普通 UDP、https://（DoH）、tls://（DoT）与 quic://（DoQ）；每行填写一个上游。")}</p>
          </div>
          <button type="button" className="btn" onClick={() => setShowPresets((prev) => !prev)}>
            <Sparkles size={14} />
            {showPresets ? t("收起加密上游预设") : t("精选加密上游")}
          </button>
        </div>

        {showPresets && presets && (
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
              <strong style={{ fontSize: 13 }}>{t("一键添加低延迟加密上游")}</strong>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => setShowPresets(false)}>
                <X size={14} />
              </button>
            </div>
            <div className="grid-3">
              {presets.upstreams.map((item) => {
                const added = existingUpstreams.has(item.address.toLowerCase());
                return (
                  <article key={item.id} className="preset-card" style={{ background: "var(--bg-surface)" }}>
                    <div className="preset-card-head">
                      <strong style={{ fontSize: 13 }}>{item.name}</strong>
                      <StatusBadge tone="info">{item.protocol.toUpperCase()}</StatusBadge>
                    </div>
                    <code style={{ fontSize: 11.5, color: "var(--text-muted)", wordBreak: "break-all" }}>
                      {item.address}
                    </code>
                    <p className="preset-card-desc">{item.privacy_note}</p>
                    <button
                      type="button"
                      className={`btn btn-sm ${added ? "" : "btn-primary"}`}
                      disabled={added}
                      onClick={() => handleAddUpstreamPreset(item)}
                    >
                      <Plus size={13} />
                      {added ? t("已配置") : t("添加此上游")}
                    </button>
                  </article>
                );
              })}
            </div>
          </div>
        )}

        <label className="field">
          <span className="field-label">{t("主上游服务器列表")}</span>
          <textarea
            id="upstream_dns"
            className="text-area mono"
            style={{ minHeight: 108 }}
            value={config.upstream_dns}
            onChange={(e) => updateConfig((prev) => ({ ...prev, upstream_dns: e.target.value }))}
          />
        </label>

        <div className="grid-2">
          <label className="field">
            <span className="field-label">{t("Fallback 后备服务器")}</span>
            <textarea
              id="fallback_dns"
              className="text-area mono"
              value={config.fallback_dns}
              placeholder="114.114.114.114"
              onChange={(e) => updateConfig((prev) => ({ ...prev, fallback_dns: e.target.value }))}
            />
            <span className="field-help">{t("所有主上游都超时或失败时自动回退尝试，留空则禁用。")}</span>
          </label>

          <label className="field">
            <span className="field-label">{t("Bootstrap DNS 服务器")}</span>
            <textarea
              id="bootstrap_dns"
              className="text-area mono"
              value={config.bootstrap_dns}
              placeholder="223.5.5.5"
              onChange={(e) => updateConfig((prev) => ({ ...prev, bootstrap_dns: e.target.value }))}
            />
            <span className="field-help">{t("用于解析 DoH/DoT/DoQ 域名自身地址，仅支持纯 IP 形式。")}</span>
          </label>
        </div>

        <div className="field">
          <span className="field-label">{t("上游调度策略")}</span>
          <div className="choice-grid">
            {(
              [
                {
                  value: "load_balance",
                  title: t("负载均衡"),
                  desc: t("按健康与响应速度优先选择单个上游，失败时自动故障切换。"),
                },
                {
                  value: "parallel_requests",
                  title: t("并行请求"),
                  desc: t("同时向多个可用上游并发查询，直接采用最先返回的有效结果。"),
                },
                {
                  value: "fastest_addr",
                  title: t("最快的 IP 地址"),
                  desc: t("并发查询上游并对返回地址测速，优先采用连通延迟最低的 IP。"),
                },
              ] as Array<{ value: UpstreamMode; title: string; desc: string }>
            ).map((mode) => (
              <button
                key={mode.value}
                type="button"
                className={`choice-card${config.upstream_mode === mode.value ? " selected" : ""}`}
                onClick={() => updateConfig((prev) => ({ ...prev, upstream_mode: mode.value }))}
              >
                <span className="choice-radio" aria-hidden="true" />
                <span className="choice-copy">
                  <strong>{mode.title}</strong>
                  <small>{mode.desc}</small>
                </span>
              </button>
            ))}
          </div>
        </div>

        <SettingSwitchRow
          id="dnssec_enabled"
          title={t("验证 DNSSEC")}
          description={t("向上游请求 DNSSEC 验证并检查 AD/SERVFAIL 标记；推荐配合可信的 DoH/DoT/DoQ 使用。")}
          checked={config.dnssec_enabled}
          onChange={(checked) => updateConfig((prev) => ({ ...prev, dnssec_enabled: checked }))}
        />
      </section>

      {/* 监听地址与分流路由 */}
      <div className="grid-2">
        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("监听地址与端口")}</h2>
              <p>{t("仅保护本机建议填 127.0.0.1；共享给局域网设备请监听 0.0.0.0 或具体局域网 IP。")}</p>
            </div>
          </div>

          <div className="grid-2">
            <label className="field">
              <span className="field-label">{t("IPv4 监听地址")}</span>
              <input
                id="listen_host"
                className="text-input mono"
                value={config.listen_host}
                placeholder="0.0.0.0"
                onChange={(e) => updateConfig((prev) => ({ ...prev, listen_host: e.target.value }))}
              />
            </label>
            <label className="field">
              <span className="field-label">{t("监听端口")}</span>
              <input
                id="listen_port"
                className="text-input tabular-nums"
                type="number"
                min={1}
                max={65535}
                value={config.listen_port}
                onChange={(e) => updateConfig((prev) => ({ ...prev, listen_port: Number(e.target.value) || 0 }))}
              />
            </label>
          </div>

          <SettingSwitchRow
            id="listen_ipv6"
            title={t("启用 IPv6 双栈监听")}
            description={t("开启后同步监听 IPv6 端口，避免系统 IPv6 DNS 绕过过滤（接管系统 DNS 时必须开启）。")}
            checked={config.listen_ipv6}
            onChange={(checked) => updateConfig((prev) => ({ ...prev, listen_ipv6: checked }))}
          />

          <label className="field">
            <span className="field-label">{t("IPv6 监听地址")}</span>
            <input
              id="listen_ipv6_host"
              className="text-input mono"
              disabled={!config.listen_ipv6}
              value={config.listen_ipv6_host}
              placeholder="::"
              onChange={(e) => updateConfig((prev) => ({ ...prev, listen_ipv6_host: e.target.value }))}
            />
            <span className="field-help">{t("接管本机系统 DNS 时需为 :: 或 ::1。")}</span>
          </label>
        </section>

        <section className="surface-panel">
          <div className="panel-header">
            <div className="panel-header-copy">
              <h2>{t("分流与专用上游")}</h2>
              <p>{t("匹配后仅使用指定上游，不回退到全局服务器；客户端分流优先级高于域名分流。")}</p>
            </div>
          </div>

          <label className="field">
            <span className="field-label">{t("域名分流规则")}</span>
            <textarea
              id="domain_upstream_rules"
              className="text-area mono"
              value={config.domain_upstream_rules}
              placeholder={"*.home.arpa => 192.168.1.1\nexample.com => https://dns.example/dns-query"}
              onChange={(e) => updateConfig((prev) => ({ ...prev, domain_upstream_rules: e.target.value }))}
            />
          </label>

          <label className="field">
            <span className="field-label">{t("客户端上游策略")}</span>
            <textarea
              id="client_upstream_rules"
              className="text-area mono"
              value={config.client_upstream_rules}
              placeholder="192.168.1.20 => 223.5.5.5"
              onChange={(e) => updateConfig((prev) => ({ ...prev, client_upstream_rules: e.target.value }))}
            />
          </label>
        </section>
      </div>

      {/* 拦截响应方式 */}
      <section className="surface-panel">
        <div className="panel-header">
          <div className="panel-header-copy">
            <h2>{t("拦截响应方式")}</h2>
            <p>{t("命中黑名单时返回给客户端的应答类型，保存后立即热生效，无需重启服务。")}</p>
          </div>
        </div>

        <div className="choice-grid">
          {(
            [
              { value: "null_ip", title: t("零地址（推荐）"), desc: t("A 返回 0.0.0.0，AAAA 返回 ::，应用兼容性最佳。") },
              { value: "nxdomain", title: "NXDOMAIN", desc: t("返回域名不存在，客户端快速放弃连接。") },
              { value: "refused", title: "REFUSED", desc: t("返回拒绝响应，部分客户端会立即停止重试。") },
              { value: "custom_ip", title: t("自定义 IP"), desc: t("返回指定局域网 IP，可用于提示页服务器。") },
            ] as Array<{ value: BlockingMode; title: string; desc: string }>
          ).map((mode) => (
            <button
              key={mode.value}
              type="button"
              className={`choice-card${config.blocking_mode === mode.value ? " selected" : ""}`}
              onClick={() => updateConfig((prev) => ({ ...prev, blocking_mode: mode.value }))}
            >
              <span className="choice-radio" aria-hidden="true" />
              <span className="choice-copy">
                <strong>{mode.title}</strong>
                <small>{mode.desc}</small>
              </span>
            </button>
          ))}
        </div>

        <div className="grid-3">
          <label className="field">
            <span className="field-label">{t("拦截响应 TTL（秒）")}</span>
            <input
              id="blocking_response_ttl"
              className="text-input tabular-nums"
              type="number"
              min={0}
              max={604800}
              value={config.blocking_response_ttl}
              onChange={(e) =>
                updateConfig((prev) => ({ ...prev, blocking_response_ttl: Number(e.target.value) || 0 }))
              }
            />
          </label>
          {config.blocking_mode === "custom_ip" && (
            <>
              <label className="field">
                <span className="field-label">{t("自定义 IPv4")}</span>
                <input
                  id="blocking_custom_ipv4"
                  className="text-input mono"
                  value={config.blocking_custom_ipv4}
                  placeholder="192.168.1.100"
                  onChange={(e) => updateConfig((prev) => ({ ...prev, blocking_custom_ipv4: e.target.value }))}
                />
              </label>
              <label className="field">
                <span className="field-label">{t("自定义 IPv6（可选）")}</span>
                <input
                  id="blocking_custom_ipv6"
                  className="text-input mono"
                  value={config.blocking_custom_ipv6}
                  placeholder="fd00::1"
                  onChange={(e) => updateConfig((prev) => ({ ...prev, blocking_custom_ipv6: e.target.value }))}
                />
              </label>
            </>
          )}
        </div>
      </section>

      {/* DNS 缓存引擎 */}
      <section className="surface-panel">
        <div className="panel-header">
          <div className="panel-header-copy">
            <h2>{t("DNS 缓存引擎")}</h2>
            <p>{t("在内存中缓存已验证的解析结果，支持乐观陈旧应答与热门域名后台预取。")}</p>
          </div>
          <button
            type="button"
            className="btn"
            disabled={!canControlRuntime}
            onClick={() => void handleClearDnsCache()}
          >
            <Eraser size={14} />
            {t("清除内存缓存")}
          </button>
        </div>

        <SettingSwitchRow
          id="dns_cache_enabled"
          title={t("启用本地 DNS 缓存")}
          description={t("显著降低重复域名查询延迟并减少向上游发起的网络请求。")}
          checked={config.dns_cache_enabled}
          onChange={(checked) => updateConfig((prev) => ({ ...prev, dns_cache_enabled: checked }))}
        />

        <div className="grid-3">
          <label className="field">
            <span className="field-label">{t("缓存容量上限（字节）")}</span>
            <input
              id="dns_cache_size"
              className="text-input tabular-nums"
              type="number"
              min={1024}
              max={536870912}
              step={1024}
              disabled={!config.dns_cache_enabled}
              value={config.dns_cache_size}
              onChange={(e) => updateConfig((prev) => ({ ...prev, dns_cache_size: Number(e.target.value) || 0 }))}
            />
            <span className="field-help">{t("当前约 {p0}", { p0: formatBytes(config.dns_cache_size) })}</span>
          </label>
          <label className="field">
            <span className="field-label">{t("最小 TTL 覆盖（秒）")}</span>
            <input
              id="dns_cache_min_ttl"
              className="text-input tabular-nums"
              type="number"
              min={0}
              max={604800}
              disabled={!config.dns_cache_enabled}
              value={config.dns_cache_min_ttl}
              onChange={(e) => updateConfig((prev) => ({ ...prev, dns_cache_min_ttl: Number(e.target.value) || 0 }))}
            />
          </label>
          <label className="field">
            <span className="field-label">{t("最大 TTL 覆盖（秒）")}</span>
            <input
              id="dns_cache_max_ttl"
              className="text-input tabular-nums"
              type="number"
              min={0}
              max={604800}
              disabled={!config.dns_cache_enabled}
              value={config.dns_cache_max_ttl}
              onChange={(e) => updateConfig((prev) => ({ ...prev, dns_cache_max_ttl: Number(e.target.value) || 0 }))}
            />
          </label>
        </div>

        <div className="grid-2">
          <div className="stack-sm">
            <SettingSwitchRow
              id="dns_cache_optimistic"
              title={t("乐观缓存")}
              description={t("条目过期后在限定陈旧期内先返回缓存并异步刷新。")}
              checked={config.dns_cache_optimistic}
              disabled={!config.dns_cache_enabled}
              onChange={(checked) => updateConfig((prev) => ({ ...prev, dns_cache_optimistic: checked }))}
            />
            <label className="field">
              <span className="field-label">{t("最大陈旧时间（秒）")}</span>
              <input
                id="dns_cache_optimistic_max_stale_seconds"
                className="text-input tabular-nums"
                type="number"
                min={60}
                max={604800}
                step={60}
                disabled={!config.dns_cache_enabled || !config.dns_cache_optimistic}
                value={config.dns_cache_optimistic_max_stale_seconds}
                onChange={(e) =>
                  updateConfig((prev) => ({
                    ...prev,
                    dns_cache_optimistic_max_stale_seconds: Number(e.target.value) || 60,
                  }))
                }
              />
            </label>
          </div>

          <div className="stack-sm">
            <SettingSwitchRow
              id="dns_cache_prefetch_enabled"
              title={t("热门域名预取")}
              description={t("高频条目临近过期时在后台自动续期，避免冷缓存卡顿。")}
              checked={config.dns_cache_prefetch_enabled}
              disabled={!config.dns_cache_enabled}
              onChange={(checked) => updateConfig((prev) => ({ ...prev, dns_cache_prefetch_enabled: checked }))}
            />
            <label className="field">
              <span className="field-label">{t("预取命中阈值")}</span>
              <input
                id="dns_cache_prefetch_hit_threshold"
                className="text-input tabular-nums"
                type="number"
                min={2}
                max={10000}
                disabled={!config.dns_cache_enabled || !config.dns_cache_prefetch_enabled}
                value={config.dns_cache_prefetch_hit_threshold}
                onChange={(e) =>
                  updateConfig((prev) => ({
                    ...prev,
                    dns_cache_prefetch_hit_threshold: Number(e.target.value) || 2,
                  }))
                }
              />
            </label>
          </div>
        </div>

        {/* 缓存实时运行指标 */}
        <div className="grid-4" style={{ paddingTop: 6 }}>
          {[
            { label: t("命中率"), value: formatRate(hits, hits + misses) },
            { label: t("命中 / 未命中"), value: `${formatCount(hits)} / ${formatCount(misses)}` },
            { label: t("当前条目 / 占用"), value: `${formatCount(stats?.cache_entries ?? 0)} · ${formatBytes(stats?.cache_bytes ?? 0)}` },
            { label: t("预取 / 淘汰"), value: `${formatCount(stats?.cache_prefetch_completed ?? 0)} / ${formatCount(stats?.cache_evictions ?? 0)}` },
          ].map((metric) => (
            <div
              key={metric.label}
              style={{
                padding: "10px 12px",
                borderRadius: 8,
                border: "1px solid var(--border-subtle)",
                background: "var(--bg-surface-subtle)",
              }}
            >
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{metric.label}</div>
              <div className="tabular-nums" style={{ fontSize: 14, fontWeight: 650, marginTop: 3 }}>
                {metric.value}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
