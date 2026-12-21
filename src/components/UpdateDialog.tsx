import { Download, ExternalLink, RefreshCw, X } from "lucide-react";
import { useEffect, useMemo } from "react";
import {
  formatUpdateBytes,
  parseReleaseNoteBlocks,
  type AppUpdateHandle,
  type UpdateDownloadProgress,
} from "../app-updater";
import { useI18n } from "../i18n";

type UpdateDialogProps = {
  open: boolean;
  currentVersion: string;
  update: AppUpdateHandle | null;
  progress: UpdateDownloadProgress;
  error: string | null;
  manualUrl: string;
  onClose: () => void;
  onSkip: () => void;
  onInstall: () => Promise<void>;
  onOpenManual: () => void;
};

export function UpdateDialog({
  open,
  currentVersion,
  update,
  progress,
  error,
  manualUrl,
  onClose,
  onSkip,
  onInstall,
  onOpenManual,
}: UpdateDialogProps) {
  const { t } = useI18n();
  const busy = progress.phase !== "idle";

  useEffect(() => {
    if (!open || busy) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [busy, onClose, open]);

  const noteBlocks = useMemo(() => parseReleaseNoteBlocks(update?.body ?? ""), [update?.body]);

  if (!open || !update) {
    return null;
  }

  const releaseDate = formatReleaseDate(update.date);
  const progressTitle =
    progress.phase === "installing"
      ? t("正在安装新版本，完成后将自动重启应用…")
      : progress.percent !== null
        ? t("正在下载更新：{p0}%", { p0: progress.percent })
        : progress.downloadedBytes > 0
          ? t("正在下载更新（{p0}）", { p0: formatUpdateBytes(progress.downloadedBytes) })
          : t("正在下载并安装…");

  const progressMeta =
    progress.phase === "downloading" && progress.totalBytes
      ? t("已下载 {p0} / {p1}", {
          p0: formatUpdateBytes(progress.downloadedBytes),
          p1: formatUpdateBytes(progress.totalBytes),
        })
      : null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="update-dialog-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !busy) onClose();
      }}
    >
      <div className="modal-panel" style={{ width: "min(540px, 100%)" }}>
        <div className="modal-header">
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <h3 id="update-dialog-title">{t("发现新版本")}</h3>
            {releaseDate && (
              <span className="mono" style={{ fontSize: 12, color: "var(--text-muted)" }}>
                {releaseDate}
              </span>
            )}
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label={t("关闭")}
            disabled={busy}
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </div>
        <div className="modal-body">
          <div style={{ display: "flex", alignItems: "center", gap: 10, fontSize: 14 }}>
            <span className="status-badge neutral mono">v{currentVersion}</span>
            <span style={{ color: "var(--text-muted)" }}>→</span>
            <span className="status-badge success mono">v{update.version}</span>
          </div>

          <div className="update-notes-box">
            {noteBlocks.length === 0 ? (
              <p className="update-notes-p">
                {t("该版本暂无详细更新说明，可点击下方按钮在浏览器查看完整 Release。")}
              </p>
            ) : (
              noteBlocks.map((block, idx) => {
                if (block.type === "heading") {
                  return (
                    <h4 key={idx} className="update-notes-heading">
                      {block.text}
                    </h4>
                  );
                }
                if (block.type === "bullet") {
                  return (
                    <div key={idx} className="update-notes-bullet">
                      <span aria-hidden="true">•</span>
                      <span>{block.text}</span>
                    </div>
                  );
                }
                return (
                  <p key={idx} className="update-notes-p">
                    {block.text}
                  </p>
                );
              })
            )}
          </div>

          {busy && (
            <div className="update-progress-card" aria-live="polite">
              <div className="update-progress-head">
                <span>{progressTitle}</span>
                {progressMeta && <span className="mono">{progressMeta}</span>}
              </div>
              <div className="update-progress-track">
                <div
                  className={`update-progress-fill${progress.percent === null ? " indeterminate" : ""}`}
                  style={progress.percent !== null ? { width: `${progress.percent}%` } : undefined}
                />
              </div>
            </div>
          )}

          {error && (
            <div className="notice-banner danger" role="alert">
              <span>{error}</span>
            </div>
          )}

          <p className="field-help">
            {t("更新安装完成后会重启桌面端，后台 DNS 服务与本机配置不会丢失。")}
          </p>
        </div>

        <div className="modal-footer" style={{ justifyContent: "space-between", flexWrap: "wrap" }}>
          <button type="button" className="btn btn-ghost btn-sm" disabled={busy} onClick={onSkip}>
            {t("跳过此版本")}
          </button>
          <div className="btn-group">
            <button type="button" className="btn" disabled={busy} onClick={onClose}>
              {t("稍后")}
            </button>
            {manualUrl && (
              <button type="button" className="btn" disabled={busy} onClick={onOpenManual}>
                <ExternalLink size={14} />
                {t("浏览器下载")}
              </button>
            )}
            <button
              type="button"
              className="btn btn-primary"
              disabled={busy}
              onClick={() => void onInstall()}
            >
              {busy ? <RefreshCw size={14} className="spin" /> : <Download size={14} />}
              {progress.phase === "installing"
                ? t("正在安装更新…")
                : progress.phase === "downloading"
                  ? t("正在下载并安装…")
                  : error
                    ? t("重试安装")
                    : t("下载并安装")}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function formatReleaseDate(raw?: string): string | null {
  if (!raw) return null;
  const parsed = new Date(raw);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString().slice(0, 10);
}
