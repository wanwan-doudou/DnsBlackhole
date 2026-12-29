import { X } from "lucide-react";
import { useEffect, useState } from "react";
import {
  replaceUnmanagedWindowsSystemDns,
  restoreMacosSystemDns,
  restoreMacosSystemDnsWithFallback,
  restoreWindowsSystemDns,
  restoreWindowsSystemDnsWithFallback,
} from "../api";
import { useI18n } from "../i18n";
import { useApp } from "../store/AppContext";
import type { SystemDnsFallback } from "../types";

type Choice = "original" | SystemDnsFallback;

function parseServers(value: string): string[] {
  return value
    .split(/[\s,;]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function SystemDnsDialog() {
  const { t } = useI18n();
  const {
    platform,
    windowsSystemDns,
    macosSystemDns,
    applyWindowsSystemDnsStatus,
    applyMacosSystemDnsStatus,
    getSessionGeneration,
    systemDnsFallbackOpen,
    setSystemDnsFallbackOpen,
    refreshPlatformAndHealth,
    pushToast,
  } = useApp();

  const isMac = platform?.os === "macos";
  const isWindows = platform?.os === "windows";
  const statusLoaded = isMac ? macosSystemDns !== null : isWindows ? windowsSystemDns !== null : false;
  const hasBackup = isMac
    ? (macosSystemDns?.backupServices.length ?? 0) > 0
    : isWindows
      ? (windowsSystemDns?.backupAdapters.length ?? 0) > 0
      : false;
  const managed = isMac
    ? (macosSystemDns?.managed ?? false)
    : isWindows
      ? (windowsSystemDns?.managed ?? false)
      : false;

  const [choice, setChoice] = useState<Choice>("original");
  const [userTouchedChoice, setUserTouchedChoice] = useState(false);
  const [customIpv4, setCustomIpv4] = useState("");
  const [customIpv6, setCustomIpv6] = useState("");
  const [submitting, setSubmitting] = useState(false);

  // 每次打开对话框时，按最新备份状态重置默认选项；在备份状态到达前绝不默认覆写原配置。
  useEffect(() => {
    if (!systemDnsFallbackOpen) {
      setUserTouchedChoice(false);
      return;
    }
    if (!userTouchedChoice && statusLoaded) {
      setChoice(hasBackup ? "original" : "automatic");
    }
  }, [systemDnsFallbackOpen, statusLoaded, hasBackup, userTouchedChoice]);

  useEffect(() => {
    if (!systemDnsFallbackOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !submitting) {
        setSystemDnsFallbackOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [systemDnsFallbackOpen, submitting, setSystemDnsFallbackOpen]);

  if (!systemDnsFallbackOpen) {
    return null;
  }

  const selectChoice = (next: Choice) => {
    setUserTouchedChoice(true);
    setChoice(next);
  };

  const handleConfirm = async () => {
    if (!statusLoaded || (!isMac && !isWindows)) {
      return;
    }
    if (choice === "original" && !hasBackup) {
      setChoice("automatic");
      return;
    }

    const selection = {
      preset: (choice === "original" ? "automatic" : choice) as SystemDnsFallback,
      ipv4Servers: choice === "custom" ? parseServers(customIpv4) : [],
      ipv6Servers: choice === "custom" ? parseServers(customIpv6) : [],
    };
    if (choice === "custom" && selection.ipv4Servers.length === 0 && selection.ipv6Servers.length === 0) {
      pushToast(t("请至少填写一个自定义 DNS 地址"), "error");
      return;
    }

    const sessionGen = getSessionGeneration();
    setSubmitting(true);
    try {
      if (isMac) {
        const next =
          choice === "original"
            ? await restoreMacosSystemDns()
            : await restoreMacosSystemDnsWithFallback(selection);
        if (sessionGen !== getSessionGeneration()) return;
        applyMacosSystemDnsStatus(next);
      } else {
        const next =
          choice === "original"
            ? await restoreWindowsSystemDns()
            : managed
              ? await restoreWindowsSystemDnsWithFallback(selection)
              : await replaceUnmanagedWindowsSystemDns(selection);
        if (sessionGen !== getSessionGeneration()) return;
        applyWindowsSystemDnsStatus(next);
      }
      await refreshPlatformAndHealth();
      if (sessionGen !== getSessionGeneration()) return;
      setSystemDnsFallbackOpen(false);
      pushToast(t("已恢复系统 DNS 设置"), "success");
    } catch (error) {
      if (sessionGen === getSessionGeneration()) {
        pushToast(error instanceof Error ? error.message : String(error), "error");
      }
    } finally {
      if (sessionGen === getSessionGeneration()) {
        setSubmitting(false);
      }
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="sys-dns-dialog-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !submitting) setSystemDnsFallbackOpen(false);
      }}
    >
      <div className="modal-panel">
        <div className="modal-header">
          <h3 id="sys-dns-dialog-title">{t("恢复或切换系统 DNS")}</h3>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label={t("关闭")}
            disabled={submitting}
            onClick={() => setSystemDnsFallbackOpen(false)}
          >
            <X size={16} />
          </button>
        </div>

        <div className="modal-body">
          {!statusLoaded ? (
            <p style={{ fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.55 }}>
              {t("正在确认系统 DNS 备份状态，请稍候…")}
            </p>
          ) : (
            <>
              <p style={{ fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.55 }}>
                {hasBackup
                  ? t("可按接管前保存的备份还原，或直接切换到自动获取 / 公共 DNS。")
                  : t("当前没有原 DNS 备份，请选择解除本机 DNS 后使用的上游方案。")}
              </p>

              <div className="stack-sm">
                {hasBackup && (
                  <button
                    type="button"
                    className={`choice-card${choice === "original" ? " selected" : ""}`}
                    onClick={() => selectChoice("original")}
                  >
                    <span className="choice-radio" aria-hidden="true" />
                    <span className="choice-copy">
                      <strong>{t("按接管前配置恢复（推荐）")}</strong>
                      <small>{t("保留接管前的自动获取或手动 DNS 设置")}</small>
                    </span>
                  </button>
                )}

                <button
                  type="button"
                  className={`choice-card${choice === "automatic" ? " selected" : ""}`}
                  onClick={() => selectChoice("automatic")}
                >
                  <span className="choice-radio" aria-hidden="true" />
                  <span className="choice-copy">
                    <strong>{t("自动获取（DHCP）")}</strong>
                    <small>{t("适合 IP 也由 DHCP 分配的网络；静态 IP 建议使用自定义 DNS")}</small>
                  </span>
                </button>

                <button
                  type="button"
                  className={`choice-card${choice === "dns114" ? " selected" : ""}`}
                  onClick={() => selectChoice("dns114")}
                >
                  <span className="choice-radio" aria-hidden="true" />
                  <span className="choice-copy">
                    <strong>114DNS</strong>
                    <small className="mono">114.114.114.114 / 114.114.115.115</small>
                  </span>
                </button>

                <button
                  type="button"
                  className={`choice-card${choice === "google" ? " selected" : ""}`}
                  onClick={() => selectChoice("google")}
                >
                  <span className="choice-radio" aria-hidden="true" />
                  <span className="choice-copy">
                    <strong>Google DNS</strong>
                    <small className="mono">8.8.8.8 / 8.8.4.4</small>
                  </span>
                </button>

                <button
                  type="button"
                  className={`choice-card${choice === "custom" ? " selected" : ""}`}
                  onClick={() => selectChoice("custom")}
                >
                  <span className="choice-radio" aria-hidden="true" />
                  <span className="choice-copy">
                    <strong>{t("自定义 DNS")}</strong>
                    <small>{t("填写希望在解除接管后使用的 DNS 服务器地址")}</small>
                  </span>
                </button>

                {choice === "custom" && (
                  <div className="grid-2" style={{ paddingTop: 4 }}>
                    <label className="field">
                      <span className="field-label">IPv4 DNS</span>
                      <input
                        className="text-input mono"
                        value={customIpv4}
                        onChange={(e) => setCustomIpv4(e.target.value)}
                        placeholder="1.1.1.1, 223.5.5.5"
                      />
                    </label>
                    <label className="field">
                      <span className="field-label">{t("IPv6 DNS（可选）")}</span>
                      <input
                        className="text-input mono"
                        value={customIpv6}
                        onChange={(e) => setCustomIpv6(e.target.value)}
                        placeholder="2606:4700:4700::1111"
                      />
                    </label>
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        <div className="modal-footer">
          <button
            type="button"
            className="btn"
            disabled={submitting}
            onClick={() => setSystemDnsFallbackOpen(false)}
          >
            {t("取消")}
          </button>
          <button
            type="button"
            className="btn btn-primary"
            disabled={submitting || !statusLoaded || (!isMac && !isWindows)}
            onClick={() => void handleConfirm()}
          >
            {submitting ? t("正在应用…") : t("确认恢复")}
          </button>
        </div>
      </div>
    </div>
  );
}
