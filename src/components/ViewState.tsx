import { Component, type ErrorInfo, type ReactNode } from "react";
import { RefreshCw, TriangleAlert } from "lucide-react";
import { useI18n } from "../i18n";
import { useApp } from "../store/AppContext";

export function ViewLoadingFallback() {
  return (
    <div className="workspace-container" aria-busy="true">
      <div className="surface-panel">
        <div className="skeleton-line" style={{ width: "26%", height: 20 }} />
        <div className="skeleton-line" style={{ width: "54%" }} />
      </div>
      <div className="surface-panel">
        <div className="skeleton-line" style={{ width: "38%" }} />
        <div className="skeleton-line" style={{ width: "86%" }} />
        <div className="skeleton-line" style={{ width: "72%" }} />
      </div>
    </div>
  );
}

type ConfigUnavailablePanelProps = {
  title?: string;
  description?: string;
  compact?: boolean;
};

/** 配置尚未返回或后台服务不可达时的统一占位：加载期展示骨架，失败时展示可恢复引导。 */
export function ConfigUnavailablePanel({
  title,
  description,
  compact = false,
}: ConfigUnavailablePanelProps) {
  const { t } = useI18n();
  const { isDesktop, configLoading, configError, refreshAll, navigate } = useApp();

  if (configLoading && !configError) {
    return (
      <div className={compact ? "surface-panel" : "workspace-container"} aria-busy="true">
        {!compact && title && (
          <header className="page-header">
            <div className="page-header-copy">
              <h1>{title}</h1>
              {description && <p>{description}</p>}
            </div>
          </header>
        )}
        <section className={compact ? "stack-sm" : "surface-panel"}>
          <div className="skeleton-line" style={{ width: "36%" }} />
          <div className="skeleton-line" style={{ width: "80%" }} />
          <div className="skeleton-line" style={{ width: "62%" }} />
        </section>
      </div>
    );
  }

  const content = (
    <section className="surface-panel">
      <div className="notice-banner warning" role="status">
        <div className="stack-sm" style={{ gap: 4 }}>
          <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <TriangleAlert size={15} />
            {t("暂时无法读取后台配置")}
          </strong>
          <span>
            {isDesktop
              ? t("后台 DNS 服务可能尚未安装或仍在启动，请完成安装后重试。")
              : t("无法连接到后端管理服务，请检查服务状态后重试。")}
          </span>
          {configError && (
            <span className="mono" style={{ fontSize: 11.5, color: "var(--text-muted)" }}>
              {configError}
            </span>
          )}
        </div>
        <div className="btn-group" style={{ flexShrink: 0 }}>
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={configLoading}
            onClick={() => void refreshAll(false)}
          >
            <RefreshCw size={13} className={configLoading ? "spin" : ""} />
            {t("重试")}
          </button>
          {isDesktop && (
            <button type="button" className="btn btn-sm" onClick={() => navigate("overview")}>
              {t("前往概览")}
            </button>
          )}
        </div>
      </div>
    </section>
  );

  if (compact) {
    return content;
  }

  return (
    <div className="workspace-container">
      {title && (
        <header className="page-header">
          <div className="page-header-copy">
            <h1>{title}</h1>
            {description && <p>{description}</p>}
          </div>
        </header>
      )}
      {content}
    </div>
  );
}

type ViewErrorBoundaryProps = {
  resetKey: string;
  onRetry: () => void;
  children: ReactNode;
};

type ViewErrorBoundaryState = {
  error: Error | null;
};

/** 捕获次级视图分包加载失败或渲染异常，避免整页崩溃白屏并提供就地重试。 */
export class ViewErrorBoundary extends Component<ViewErrorBoundaryProps, ViewErrorBoundaryState> {
  state: ViewErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ViewErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("视图加载或渲染异常", error, info);
  }

  componentDidUpdate(prevProps: ViewErrorBoundaryProps) {
    if (prevProps.resetKey !== this.props.resetKey && this.state.error !== null) {
      this.setState({ error: null });
    }
  }

  private handleRetry = () => {
    this.props.onRetry();
    this.setState({ error: null });
  };

  render() {
    if (this.state.error) {
      return <ViewLoadErrorCard message={this.state.error.message} onRetry={this.handleRetry} />;
    }
    return this.props.children;
  }
}

function ViewLoadErrorCard({ message, onRetry }: { message: string; onRetry: () => void }) {
  const { t } = useI18n();
  return (
    <div className="workspace-container">
      <section className="surface-panel">
        <div className="notice-banner danger" role="alert">
          <div className="stack-sm" style={{ gap: 4 }}>
            <strong style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <TriangleAlert size={15} />
              {t("页面模块加载失败")}
            </strong>
            <span>{message || t("请检查网络连接或服务状态后重试。")}</span>
          </div>
          <div className="btn-group" style={{ flexShrink: 0 }}>
            <button type="button" className="btn btn-primary btn-sm" onClick={onRetry}>
              <RefreshCw size={13} />
              {t("重新加载")}
            </button>
            <button type="button" className="btn btn-sm" onClick={() => window.location.reload()}>
              {t("刷新整个页面")}
            </button>
          </div>
        </div>
      </section>
    </div>
  );
}
