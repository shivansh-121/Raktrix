import { Menu, Plus, Shield } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { useAuth } from "@/context/AuthContext";
import { canWriteAssets, ROLE_LABELS } from "@/lib/utils";
import type { HealthResponse, NavRouteKey } from "@/types/api";

const ROUTE_TITLES: Record<NavRouteKey, { title: string; section: string }> = {
  overview: { title: "Security Overview", section: "Command Center" },
  "threat-center": { title: "Threat Center", section: "Detection & Response" },
  "github-security": { title: "GitHub Repository Security", section: "AppSec" },
  "database-security": { title: "Database Security", section: "Data Protection" },
  "api-security": { title: "API & Backend Security", section: "Runtime Telemetry" },
  "ai-security": { title: "AI Application Security", section: "Agent Guardrails" },
  assets: { title: "Assets & Infrastructure", section: "Inventory" },
  vulnerabilities: { title: "Vulnerabilities", section: "Findings" },
  reports: { title: "Security Reports", section: "Compliance & Posture" },
  integrations: { title: "Integrations & Connectors", section: "Control Plane" },
  policies: { title: "Security Policies", section: "Governance" },
  team: { title: "Team & Organizations", section: "Multi-Tenant RBAC" },
  "audit-logs": { title: "Audit Logs", section: "Immutable Trail" },
  "audit-log-detail": { title: "Audit Log Detail", section: "Immutable Trail" },
  settings: { title: "Settings", section: "Workspace & Account" },
};

interface TopBarProps {
  activeRoute: NavRouteKey;
  health: HealthResponse | null;
  onOpenMobileNav: () => void;
  onOpenRegisterAsset: () => void;
}

export function TopBar({
  activeRoute,
  health,
  onOpenMobileNav,
  onOpenRegisterAsset,
}: TopBarProps) {
  const { activeOrg } = useAuth();
  const meta = ROUTE_TITLES[activeRoute];
  const apiHealthy = health?.status === "ok" && health?.database === "connected";

  return (
    <header className="flex h-14 shrink-0 items-center justify-between border-b border-[#2A2A2A] bg-[#0A0A0A]/90 px-4 lg:px-6">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileNav}
          className="rounded p-1.5 text-[#A0A0A0] hover:bg-[#191919] hover:text-[#F5F5F5] lg:hidden"
          aria-label="Open menu"
        >
          <Menu className="h-4 w-4" />
        </button>

        <div className="min-w-0">
          <div className="flex items-center gap-1.5 text-[11px] leading-tight text-[#747474]">
            <span className="shrink-0 whitespace-nowrap">{meta.section}</span>
            {activeOrg && (
              <>
                <span className="shrink-0">/</span>
                <span className="min-w-0 truncate font-mono text-[#A0A0A0]">{activeOrg.slug}</span>
              </>
            )}
          </div>
          <h1 className="truncate text-sm font-semibold leading-tight text-[#F5F5F5]">
            {meta.title}
          </h1>
        </div>
      </div>

      <div className="flex items-center gap-2.5">
        <div
          className="hidden items-center gap-1.5 rounded-md border border-[#2A2A2A] bg-[#111111] px-2.5 py-1 text-xs sm:flex"
          title={
            health
              ? `Database: ${health.database} | Redis: ${health.redis}`
              : "Checking API status"
          }
        >
          <span
            className={`h-1.5 w-1.5 rounded-full ${
              apiHealthy ? "bg-[#22E06A]" : "bg-[#FF4D5A]"
            }`}
          />
          <span className="font-mono text-[11px] text-[#A0A0A0]">
            {apiHealthy ? "Control Plane Online" : "API Checking"}
          </span>
        </div>

        {activeOrg && (
          <Badge tone="info" className="hidden md:inline-flex">
            <Shield className="h-3 w-3" />
            {ROLE_LABELS[activeOrg.role]}
          </Badge>
        )}

        {activeOrg && canWriteAssets(activeOrg.role) && (
          <Button size="sm" onClick={onOpenRegisterAsset} aria-label="Register Asset">
            <Plus className="h-3.5 w-3.5" />
            <span className="hidden sm:inline">Register Asset</span>
          </Button>
        )}
      </div>
    </header>
  );
}
