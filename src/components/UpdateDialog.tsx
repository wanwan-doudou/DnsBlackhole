import type { Update } from "@tauri-apps/plugin-updater";
import { Download, ExternalLink, X } from "lucide-react";
import { useState } from "react";
import { useI18n } from "../i18n";

type UpdateDialogProps = {
  open: boolean;
  currentVersion: string;
  update: Update | null;
  releaseNotes: string;
  manualUrl: string;
  onClose: () => void;
  onInstall: () => Promise<void>;
  onOpenManual: () => void;
};

export function UpdateDialog({
  open,
  currentVersion,
  update,
  releaseNotes,
  manualUrl,
  onClose,
  onInstall,
  onOpenManual,
}: UpdateDialogProps) {
  const { t } = useI18n();
  const [installing, setInstalling] = useState(false);

  if (!open || !update) {
    return null;
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="update-dialog-title"
      onClick={(e) => {
        if (e.target === e.currentTarget && !installing) onClose();
      }}
    >
      <div className="modal-panel">
        <div className="modal-header">
          <h3 id="update-dialog-title">{t("发现新版本")}</h3>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label={t("关闭")}
            disabled={installing}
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
          <div
            style={{
              maxHeight: 260,
              overflowY: "auto",
              padding: "12px 14px",
              borderRadius: 8,
              border: "1px solid var(--border-subtle)",
              background: "var(--bg-surface-subtle)",
              fontSize: 13,
              lineHeight: 1.6,
              whiteSpace: "pre-wrap",
              color: "var(--text-secondary)",
            }}
          >
            {releaseNotes || t("该版本暂无详细更新说明，可点击下方按钮在浏览器查看完整 Release。")}
          </div>
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" disabled={installing} onClick={onClose}>
            {t("稍后")}
          </button>
          {manualUrl && (
            <button type="button" className="btn" disabled={installing} onClick={onOpenManual}>
              <ExternalLink size={14} />
              {t("浏览器下载")}
            </button>
          )}
          <button
            type="button"
            className="btn btn-primary"
            disabled={installing}
            onClick={async () => {
              setInstalling(true);
              try {
                await onInstall();
              } finally {
                setInstalling(false);
              }
            }}
          >
            <Download size={14} />
            {installing ? t("正在下载并安装…") : t("下载并安装")}
          </button>
        </div>
      </div>
    </div>
  );
}
