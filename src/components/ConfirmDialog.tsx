import { X } from "lucide-react";
import { useEffect } from "react";
import { useI18n } from "../i18n";
import type { ConfirmDialogRequest } from "../types";

type ConfirmDialogProps = {
  request: ConfirmDialogRequest | null;
  onResolve: (accepted: boolean) => void;
};

export function ConfirmDialog({ request, onResolve }: ConfirmDialogProps) {
  const { t } = useI18n();

  useEffect(() => {
    if (!request) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onResolve(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [request, onResolve]);

  if (!request) {
    return null;
  }

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
      onClick={(event) => {
        if (event.target === event.currentTarget) {
          onResolve(false);
        }
      }}
    >
      <div className="modal-panel" style={{ maxWidth: 440 }}>
        <div className="modal-header">
          <h3 id="confirm-dialog-title">{request.title}</h3>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            aria-label={t("关闭")}
            onClick={() => onResolve(false)}
          >
            <X size={16} strokeWidth={1.75} />
          </button>
        </div>
        <div className="modal-body">
          <p style={{ fontSize: 13.5, color: "var(--text-secondary)", lineHeight: 1.6 }}>
            {request.message}
          </p>
        </div>
        <div className="modal-footer">
          <button type="button" className="btn" onClick={() => onResolve(false)}>
            {request.cancelLabel ?? t("取消")}
          </button>
          <button
            type="button"
            className={`btn ${request.danger ? "btn-danger" : "btn-primary"}`}
            onClick={() => onResolve(true)}
            autoFocus
          >
            {request.confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
