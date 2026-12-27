import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { CreateOrgModal } from "@/components/CreateOrgModal";
import { NotificationsDrawer } from "@/components/NotificationsDrawer";
import { RegisterAssetModal } from "@/components/RegisterAssetModal";
import { Sidebar } from "@/components/layout/Sidebar";
import { TopBar } from "@/components/layout/TopBar";
import { AuthProvider, useAuth } from "@/context/AuthContext";
import { ToastProvider } from "@/context/ToastContext";
import { api } from "@/lib/api";
import { canViewAuditLogs } from "@/lib/utils";
import { AiSecurityPage } from "@/pages/AiSecurityPage";
import { ApiSecurityPage } from "@/pages/ApiSecurityPage";
import { AssetsPage } from "@/pages/AssetsPage";
import { AuditLogsPage } from "@/pages/AuditLogsPage";
import { AuditLogDetailPage } from "@/pages/AuditLogDetailPage";
import { AuthPage } from "@/pages/AuthPage";
import { DatabaseSecurityPage } from "@/pages/DatabaseSecurityPage";
import { GitHubSecurityPage } from "@/pages/GitHubSecurityPage";
import { IntegrationsPage } from "@/pages/IntegrationsPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { SecurityPoliciesPage } from "@/pages/SecurityPoliciesPage";
import { SecurityReportsPage } from "@/pages/SecurityReportsPage";
import { SettingsPage } from "@/pages/SettingsPage";
import { TeamPage } from "@/pages/TeamPage";
import { ThreatCenterPage } from "@/pages/ThreatCenterPage";
import { VulnerabilitiesPage } from "@/pages/VulnerabilitiesPage";
import type { HealthResponse, NavRouteKey } from "@/types/api";

function CommandCenterShell() {
  const { user, organizations, activeOrg, loading } = useAuth();

  const [activeRoute, setActiveRoute] = useState<NavRouteKey>("overview");
  const [selectedAuditLogId, setSelectedAuditLogId] = useState<string | null>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [createOrgOpen, setCreateOrgOpen] = useState(false);
  const [notificationsOpen, setNotificationsOpen] = useState(false);
  const [registerAssetOpen, setRegisterAssetOpen] = useState(false);
  const [refreshSignal, setRefreshSignal] = useState(0);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [deniedAuditCount, setDeniedAuditCount] = useState(0);

  const loadHealth = useCallback(async () => {
    try {
      const status = await api.health();
      setHealth(status);
    } catch {
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    void loadHealth();
    const timer = setInterval(() => void loadHealth(), 30000);
    return () => clearInterval(timer);
  }, [loadHealth]);

  useEffect(() => {
    if (!activeOrg) {
      setDeniedAuditCount(0);
      return;
    }
    const fetchCounts = async () => {
      let totalAlerts = 0;
      try {
        const notifs = await api.listNotifications(activeOrg.id);
        totalAlerts += notifs.unread_count;
      } catch {
        // Ignore if transient
      }
      if (canViewAuditLogs(activeOrg.role)) {
        try {
          const denied = await api.listAuditLogs(activeOrg.id, { status: "denied", limit: 1 });
          totalAlerts += denied.total;
        } catch {
          // Ignore
        }
      }
      setDeniedAuditCount(totalAlerts);
    };
    void fetchCounts();
  }, [activeOrg, refreshSignal]);

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#050505]">
        <div className="flex items-center gap-3 text-xs font-mono text-[#A0A0A0]">
          <span className="h-2.5 w-2.5 animate-ping rounded-full bg-[#22E06A]" />
          Initializing Raktrix Control Plane...
        </div>
      </div>
    );
  }

  if (!user) {
    return <AuthPage />;
  }

  const needsInitialOrg = organizations.length === 0;

  const renderPage = () => {
    switch (activeRoute) {
      case "overview":
        return (
          <OverviewPage
            refreshSignal={refreshSignal}
            onNavigate={setActiveRoute}
            onOpenRegisterAsset={() => setRegisterAssetOpen(true)}
          />
        );
      case "threat-center":
        return (
          <ThreatCenterPage onChanged={() => setRefreshSignal((n) => n + 1)} />
        );
      case "ai-security":
        return (
          <AiSecurityPage onChanged={() => setRefreshSignal((n) => n + 1)} />
        );
      case "github-security":
        return (
          <GitHubSecurityPage onScanCompleted={() => setRefreshSignal((n) => n + 1)} />
        );
      case "database-security":
        return (
          <DatabaseSecurityPage onChanged={() => setRefreshSignal((n) => n + 1)} />
        );
      case "api-security":
        return (
          <ApiSecurityPage onChanged={() => setRefreshSignal((n) => n + 1)} />
        );
      case "vulnerabilities":
        return (
          <VulnerabilitiesPage onChanged={() => setRefreshSignal((n) => n + 1)} />
        );
      case "policies":
        return (
          <SecurityPoliciesPage onChanged={() => setRefreshSignal((n) => n + 1)} />
        );
      case "reports":
        return <SecurityReportsPage />;
      case "assets":
        return (
          <AssetsPage
            refreshSignal={refreshSignal}
            onOpenRegisterAsset={() => setRegisterAssetOpen(true)}
          />
        );
      case "team":
        return <TeamPage onOpenCreateOrg={() => setCreateOrgOpen(true)} />;
      case "audit-logs":
        return (
          <AuditLogsPage
            onOpenDetail={(logId) => {
              setSelectedAuditLogId(logId);
              setActiveRoute("audit-log-detail");
            }}
          />
        );
      case "audit-log-detail":
        return (
          <AuditLogDetailPage
            logId={selectedAuditLogId}
            onBack={() => setActiveRoute("audit-logs")}
          />
        );
      case "integrations":
        return <IntegrationsPage />;
      case "settings":
        return <SettingsPage health={health} />;
      default:
        return (
          <OverviewPage
            refreshSignal={refreshSignal}
            onNavigate={setActiveRoute}
            onOpenRegisterAsset={() => setRegisterAssetOpen(true)}
          />
        );
    }
  };

  return (
    <div className="flex h-screen overflow-hidden bg-[#050505] text-[#F5F5F5]">
      <Sidebar
        activeRoute={activeRoute}
        onNavigate={setActiveRoute}
        collapsed={sidebarCollapsed}
        onToggleCollapse={() => setSidebarCollapsed((c) => !c)}
        mobileOpen={mobileNavOpen}
        onCloseMobile={() => setMobileNavOpen(false)}
        onOpenCreateOrg={() => setCreateOrgOpen(true)}
        onOpenNotifications={() => setNotificationsOpen(true)}
        deniedAuditCount={deniedAuditCount}
      />

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <TopBar
          activeRoute={activeRoute}
          health={health}
          onOpenMobileNav={() => setMobileNavOpen(true)}
          onOpenRegisterAsset={() => setRegisterAssetOpen(true)}
        />

        <main className="flex-1 overflow-y-auto px-4 py-6 lg:px-6">
          <div className="mx-auto max-w-7xl">
            <AnimatePresence mode="wait">
              <motion.div
                key={`${activeRoute}-${activeOrg?.id || "none"}`}
                initial={{ opacity: 0, y: 4 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.14 }}
              >
                {renderPage()}
              </motion.div>
            </AnimatePresence>
          </div>
        </main>
      </div>

      <CreateOrgModal
        open={needsInitialOrg || createOrgOpen}
        dismissible={!needsInitialOrg}
        onClose={() => setCreateOrgOpen(false)}
      />

      {activeOrg && (
        <RegisterAssetModal
          open={registerAssetOpen}
          orgId={activeOrg.id}
          onClose={() => setRegisterAssetOpen(false)}
          onCreated={() => setRefreshSignal((n) => n + 1)}
        />
      )}

      {activeOrg && (
        <NotificationsDrawer
          open={notificationsOpen}
          onClose={() => setNotificationsOpen(false)}
          onOpenAuditLogs={() => setActiveRoute("audit-logs")}
          onUpdated={() => setRefreshSignal((n) => n + 1)}
        />
      )}
    </div>
  );
}

export function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <CommandCenterShell />
      </AuthProvider>
    </ToastProvider>
  );
}

export default App;
