import { lazy, Suspense } from "react";
import { CommandPalette } from "./components/CommandPalette";
import { ConfirmDialog } from "./components/ConfirmDialog";
import { Sidebar } from "./components/Sidebar";
import { StickySaveBar } from "./components/StickySaveBar";
import { SystemDnsDialog } from "./components/SystemDnsDialog";
import { ToastStack } from "./components/ToastStack";
import { UpdateDialog } from "./components/UpdateDialog";
import { WebAuthGate } from "./components/WebAuthGate";
import { RELEASES_URL } from "./app-updater";
import { useApp } from "./store/AppContext";
import { OverviewView } from "./views/OverviewView";

// 次级视图按需分包，缩短桌面首屏加载时间并控制单包体积
const QueryLogsView = lazy(() => import("./views/QueryLogsView").then((m) => ({ default: m.QueryLogsView })));
const ClientsView = lazy(() => import("./views/ClientsView").then((m) => ({ default: m.ClientsView })));
const FilteringView = lazy(() => import("./views/FilteringView").then((m) => ({ default: m.FilteringView })));
const DnsEngineView = lazy(() => import("./views/DnsEngineView").then((m) => ({ default: m.DnsEngineView })));
const DiagnosticsSecurityView = lazy(() =>
  import("./views/DiagnosticsSecurityView").then((m) => ({ default: m.DiagnosticsSecurityView })),
);
const SettingsAboutView = lazy(() =>
  import("./views/SettingsAboutView").then((m) => ({ default: m.SettingsAboutView })),
);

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

  // Web 管理后台未通过认证前不挂载任何受保护工作区、草稿或全局快捷键组件，防止注销/401 后页面残留。
  const webLocked = !isDesktop && (!webAuthState || !webAuthState.authenticated);
  if (webLocked) {
    return (
      <>
        <WebAuthGate />
        <ToastStack toasts={toasts} onDismiss={dismissToast} />
      </>
    );
  }

  return (
    <>
      <div className="app-frame">
        <Sidebar />
        <div className="app-workspace">
          <main className="workspace-scroll">
            {activeView === "overview" && <OverviewView />}
            <Suspense fallback={<div className="page-container" aria-busy="true" />}>
              {activeView === "logs" && <QueryLogsView />}
              {activeView === "clients" && <ClientsView />}
              {activeView === "filtering" && <FilteringView />}
              {activeView === "dns" && <DnsEngineView />}
              {activeView === "diagnostics" && <DiagnosticsSecurityView />}
              {activeView === "settings" && <SettingsAboutView />}
            </Suspense>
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
