import { AlertCircle, CheckCircle2, Info, TriangleAlert, X } from "lucide-react";
import { useI18n } from "../i18n";
import type { ToastMessage } from "../types";

type ToastStackProps = {
  toasts: ToastMessage[];
  onDismiss: (id: string) => void;
};

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  const { t } = useI18n();
  if (toasts.length === 0) return null;

  return (
    <div className="toast-stack" aria-live="polite" role="status">
      {toasts.map((toast) => (
        <div key={toast.id} className={`toast-item ${toast.tone}`}>
          <span style={{ flexShrink: 0, marginTop: 1 }}>
            {toast.tone === "success" && <CheckCircle2 size={16} color="var(--success)" />}
            {toast.tone === "error" && <AlertCircle size={16} color="var(--danger)" />}
            {toast.tone === "warning" && <TriangleAlert size={16} color="var(--warning)" />}
            {toast.tone === "info" && <Info size={16} color="var(--info)" />}
          </span>
          <span style={{ flex: 1, lineHeight: 1.45 }}>{toast.text}</span>
          <button
            type="button"
            className="btn btn-ghost btn-icon"
            style={{ width: 22, height: 22 }}
            aria-label={t("关闭")}
            onClick={() => onDismiss(toast.id)}
          >
            <X size={13} />
          </button>
        </div>
      ))}
    </div>
  );
}
