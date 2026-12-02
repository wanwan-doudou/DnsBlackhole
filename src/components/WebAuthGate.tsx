import { useState } from "react";
import { loginWebAdmin, setupWebAdminPassword, WebAuthError } from "../api";
import appIconUrl from "../app-icon.png";
import { useI18n } from "../i18n";
import { passwordIssue } from "../login";
import { useApp } from "../store/AppContext";

export function WebAuthGate() {
  const { t } = useI18n();
  const { isDesktop, webAuthState, webAuthNotice, webAuthError, retryWebAuth, onWebAuthenticated } = useApp();
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  if (isDesktop || webAuthState?.authenticated) {
    return null;
  }

  if (webAuthError) {
    return (
      <div className="auth-gate-shell">
        <section className="auth-gate-box">
          <div className="auth-gate-brand">
            <img src={appIconUrl} alt="" />
            <div>
              <strong>DnsBlackhole</strong>
              <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("Web 管理后台")}</div>
            </div>
          </div>
          <h1 style={{ fontSize: 19 }}>{t("暂时无法连接管理服务")}</h1>
          <p style={{ fontSize: 13, color: "var(--text-secondary)" }}>
            {t("浏览器无法读取认证状态。请检查服务状态和网络连接，然后重试。")}
          </p>
          <div className="notice-banner danger">{webAuthError}</div>
          <button type="button" className="btn btn-primary" onClick={() => void retryWebAuth()}>
            {t("重试")}
          </button>
        </section>
      </div>
    );
  }

  if (!webAuthState) {
    return (
      <div className="auth-gate-shell">
        <div className="auth-gate-box">
          <span style={{ color: "var(--text-muted)" }}>{t("正在检查认证状态…")}</span>
        </div>
      </div>
    );
  }

  const isSetup = !webAuthState.passwordConfigured;

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setErrorText(null);
    if (isSetup) {
      const issue = passwordIssue(password, confirm);
      if (issue) {
        setErrorText(issue);
        return;
      }
    } else if (!password) {
      setErrorText(t("请输入管理密码"));
      return;
    }

    setSubmitting(true);
    try {
      if (isSetup) {
        await setupWebAdminPassword(password);
      } else {
        await loginWebAdmin(password);
      }
      setPassword("");
      setConfirm("");
      await onWebAuthenticated();
    } catch (error) {
      if (error instanceof WebAuthError && error.reason === "already_configured") {
        await retryWebAuth();
      }
      setErrorText(error instanceof Error ? error.message : String(error));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-gate-shell">
      <form className="auth-gate-box" onSubmit={(e) => void handleSubmit(e)}>
        <div className="auth-gate-brand">
          <img src={appIconUrl} alt="" />
          <div>
            <strong>DnsBlackhole</strong>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{t("Web 管理后台")}</div>
          </div>
        </div>

        <h1 style={{ fontSize: 19 }}>{isSetup ? t("设置管理密码") : t("登录 DnsBlackhole")}</h1>
        <p style={{ fontSize: 13, color: "var(--text-secondary)", lineHeight: 1.55 }}>
          {isSetup
            ? t("这个管理页面在局域网内可达，任何能访问它的设备都能改配置、停 DNS、看全部查询记录。请先设置一个管理密码。")
            : t("请输入管理密码以继续管理这台 DnsBlackhole。")}
        </p>

        {webAuthNotice && <div className="notice-banner warning">{webAuthNotice}</div>}

        <label className="field">
          <span className="field-label">{t("管理密码")}</span>
          <input
            className="text-input"
            type="password"
            autoComplete={isSetup ? "new-password" : "current-password"}
            maxLength={128}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
            required
          />
          {isSetup && (
            <span className="field-help">{t("至少 {p0} 个字符，最多 {p1} 字节。", { p0: 8, p1: 128 })}</span>
          )}
        </label>

        {isSetup && (
          <label className="field">
            <span className="field-label">{t("再次输入以确认")}</span>
            <input
              className="text-input"
              type="password"
              autoComplete="new-password"
              maxLength={128}
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              required
            />
          </label>
        )}

        {errorText && <div className="field-error" role="alert">{errorText}</div>}

        <button type="submit" className="btn btn-primary" disabled={submitting} style={{ height: 40 }}>
          {submitting ? t("处理中…") : isSetup ? t("设置并进入") : t("登录")}
        </button>

        <p style={{ fontSize: 12, color: "var(--text-muted)", borderTop: "1px solid var(--border-subtle)", paddingTop: 12 }}>
          {isSetup
            ? t("也可以在这台机器上执行 dnsblackhole-service web-auth set-password 来设置。")
            : t("忘记密码时在这台机器上执行 dnsblackhole-service web-auth reset 清除后重设。")}
        </p>
      </form>
    </div>
  );
}
