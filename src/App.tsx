import { Suspense, useEffect, useState } from "react";
import { CommandPalette } from "./components/CommandPalette";
import { ConfirmDialog } from "./components/ConfirmDialog";
import { Sidebar } from "./components/Sidebar";
import { StickySaveBar } from "./components/StickySaveBar";
import { SystemDnsDialog } from "./components/SystemDnsDialog";
import { ToastStack } from "./components/ToastStack";
import { UpdateDialog } from "./components/UpdateDialog";
import { ViewErrorBoundary, ViewLoadingFallback } from "./components/ViewState";
import { WebAuthGate } from "./components/WebAuthGate";
import { RELEASES_URL } from "./app-updater";
import { useApp } from "./store/AppContext";
import { OverviewView } from "./views/OverviewView";
import {
  getSecondaryViewComponent,
  isSecondaryView,
  resetSecondaryViewComponent,
  scheduleSecondaryViewsPreload,
} from "./views/viewRegistry";

export function App() {
  const {
    activeView,
    isDesktop,
    appVersion,
    webAuthState,
    toasts,
    dismissToast,
    confirmRequest,
    resolveConfirm,
    availableUpdate,
    updateDialogOpen,
    updateProgress,
    updateError,
    dismissUpdateDialog,
    skipAvailableUpdate,
    installAvailableUpdate,
    openReleasesPage,
  } = useApp();
  const [viewRetryNonce, setViewRetryNonce] = useState(0);

  // Web 管理后台未通过认证前不挂载任何受保护工作区、草稿或全局快捷键组件，防止注销/401 后页面残留。
  const webLocked = !isDesktop && (!webAuthState || !webAuthState.authenticated);

  // 首屏挂载完成后在浏览器空闲期预热次级视图分包，避免首次切页闪白。
  useEffect(() => {
    if (webLocked) {
      return;
    }
    return scheduleSecondaryViewsPreload();
  }, [webLocked]);

  if (webLocked) {
    return (
      <>
        <WebAuthGate />
        <ToastStack toasts={toasts} onDismiss={dismissToast} />
      </>
    );
  }

  const SecondaryView = isSecondaryView(activeView) ? getSecondaryViewComponent(activeView) : null;

  return (
    <>
      <div className="app-frame">
        <Sidebar />
        <div className="app-workspace">
          <main className="workspace-scroll">
            {/* Suspense 边界在首屏即常驻挂载，使 startTransition 从概览切向未预热模块时保留当前画面不闪空白 */}
            <ViewErrorBoundary
              resetKey={`${activeView}-${viewRetryNonce}`}
              onRetry={() => {
                if (isSecondaryView(activeView)) {
                  resetSecondaryViewComponent(activeView);
                }
                setViewRetryNonce((prev) => prev + 1);
              }}
            >
              <Suspense fallback={<ViewLoadingFallback />}>
                {activeView === "overview" ? (
                  <OverviewView />
                ) : (
                  SecondaryView && <SecondaryView key={`${activeView}-${viewRetryNonce}`} />
                )}
              </Suspense>
            </ViewErrorBoundary>
          </main>
          <StickySaveBar />
        </div>
      </div>

      <CommandPalette />
      <SystemDnsDialog />
      <UpdateDialog
        open={updateDialogOpen}
        currentVersion={appVersion}
        update={availableUpdate}
        progress={updateProgress}
        error={updateError}
        manualUrl={RELEASES_URL}
        onClose={dismissUpdateDialog}
        onSkip={skipAvailableUpdate}
        onInstall={installAvailableUpdate}
        onOpenManual={() => void openReleasesPage()}
      />
      <ConfirmDialog request={confirmRequest} onResolve={resolveConfirm} />
      <ToastStack toasts={toasts} onDismiss={dismissToast} />
    </>
  );
}
