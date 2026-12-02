import { RotateCcw, Save, SlidersHorizontal } from "lucide-react";
import { useI18n } from "../i18n";
import { useApp } from "../store/AppContext";

export function StickySaveBar() {
  const { t } = useI18n();
  const { configDirty, changedFieldCount, configSaving, discardConfig, saveConfig } = useApp();

  if (!configDirty) {
    return null;
  }

  return (
    <div className="sticky-save-bar" role="region" aria-label={t("未保存的配置更改")}>
      <div className="sticky-save-info">
        <SlidersHorizontal size={16} strokeWidth={1.8} />
        <span>
          {t("当前有 {p0} 项配置更改尚未保存（按 Ctrl/Cmd + S 快速保存）", {
            p0: changedFieldCount,
          })}
        </span>
      </div>
      <div className="sticky-save-actions">
        <button
          type="button"
          className="btn btn-sm"
          disabled={configSaving}
          onClick={discardConfig}
        >
          <RotateCcw size={14} strokeWidth={1.8} />
          {t("放弃更改")}
        </button>
        <button
          type="button"
          className="btn btn-primary btn-sm"
          disabled={configSaving}
          onClick={() => void saveConfig()}
        >
          <Save size={14} strokeWidth={1.8} />
          {configSaving ? t("正在保存…") : t("保存全部更改")}
        </button>
      </div>
    </div>
  );
}
