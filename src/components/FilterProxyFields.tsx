import { useI18n } from "../i18n";
import type { FilterProxyMode } from "../types";
import { CustomSelect } from "./CustomSelect";

type FilterProxyFieldsProps = {
  mode: FilterProxyMode;
  proxyUrl: string;
  cachedSystemProxy: string;
  detectedSystemProxy: string | null;
  isDesktop: boolean;
  layout?: "inline" | "stack";
  onModeChange: (mode: FilterProxyMode) => void;
  onProxyUrlChange: (url: string) => void;
};

const PROXY_PLACEHOLDER = "http://127.0.0.1:7897 / socks5h://127.0.0.1:7897";

export function FilterProxyFields({
  mode,
  proxyUrl,
  cachedSystemProxy,
  detectedSystemProxy,
  isDesktop,
  layout = "stack",
  onModeChange,
  onProxyUrlChange,
}: FilterProxyFieldsProps) {
  const { t } = useI18n();

  const activeSystemProxy = detectedSystemProxy || (!isDesktop ? cachedSystemProxy.trim() : "");
  const helperText =
    mode === "system"
      ? activeSystemProxy
        ? t("已检测到系统代理：{p0}（代理不可达时自动回退直连）", { p0: activeSystemProxy })
        : t("当前未检测到系统代理，将直接连接")
      : mode === "direct"
        ? t("所有远程清单均直接连接下载，不经过代理")
        : t("支持 HTTP、HTTPS 与 SOCKS5/SOCKS5H 代理地址");

  const options = [
    { value: "system" as const, label: t("跟随系统代理") },
    { value: "direct" as const, label: t("直接连接") },
    { value: "custom" as const, label: t("自定义代理") },
  ];

  if (layout === "inline") {
    return (
      <div
        className="stack-sm"
        style={{
          padding: "12px 14px",
          borderRadius: 10,
          border: "1px solid var(--border-subtle)",
          background: "var(--bg-surface-subtle)",
        }}
      >
        <div
          style={{
            display: "flex",
            flexWrap: "wrap",
            alignItems: "flex-end",
            gap: 12,
          }}
        >
          <div className="field" style={{ flex: "0 0 210px" }}>
            <span className="field-label">{t("订阅下载代理")}</span>
            <CustomSelect
              id="filter_proxy_mode"
              ariaLabel={t("订阅下载代理")}
              value={mode}
              options={options}
              onChange={(val) => onModeChange(val as FilterProxyMode)}
            />
          </div>

          {mode === "custom" && (
            <label className="field" style={{ flex: "1 1 280px" }}>
              <span className="field-label">{t("自定义代理地址")}</span>
              <input
                id="filter_proxy_url"
                className="text-input mono"
                value={proxyUrl}
                placeholder={PROXY_PLACEHOLDER}
                onChange={(e) => onProxyUrlChange(e.target.value)}
              />
            </label>
          )}
        </div>
        <span className={`field-help${mode === "system" && activeSystemProxy ? " mono" : ""}`}>
          {helperText}
        </span>
      </div>
    );
  }

  return (
    <>
      <div className="field">
        <span className="field-label">{t("订阅下载代理")}</span>
        <CustomSelect
          id="filter_proxy_mode"
          ariaLabel={t("订阅下载代理")}
          value={mode}
          options={options}
          onChange={(val) => onModeChange(val as FilterProxyMode)}
        />
        <span className={`field-help${mode === "system" && activeSystemProxy ? " mono" : ""}`}>
          {helperText}
        </span>
      </div>

      {mode === "custom" && (
        <label className="field">
          <span className="field-label">{t("自定义代理地址")}</span>
          <input
            id="filter_proxy_url"
            className="text-input mono"
            value={proxyUrl}
            placeholder={PROXY_PLACEHOLDER}
            onChange={(e) => onProxyUrlChange(e.target.value)}
          />
        </label>
      )}
    </>
  );
}
