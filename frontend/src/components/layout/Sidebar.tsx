import { useState } from "react";
import {
  Activity,
  Bell,
  Blocks,
  Bot,
  Building2,
  Check,
  ChevronDown,
  ChevronsLeft,
  ChevronsRight,
  Database,
  FileBarChart2,
  FolderGit2,
  LayoutDashboard,
  LogOut,
  Plus,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { useAuth } from "@/context/AuthContext";
import { cn, ROLE_LABELS } from "@/lib/utils";
import type { NavRouteKey } from "@/types/api";

interface NavItem {
  key: NavRouteKey;
  label: string;
  icon: typeof LayoutDashboard;
  phaseBadge?: string;
}

const MAIN_NAV: NavItem[] = [
  { key: "overview", label: "Overview", icon: LayoutDashboard },
  { key: "threat-center", label: "Threat Center", icon: ShieldAlert },
  { key: "github-security", label: "GitHub Security", icon: FolderGit2 },
  { key: "database-security", label: "Database Security", icon: Database },
  { key: "api-security", label: "API & Backend Security", icon: Activity },
  { key: "ai-security", label: "AI Security", icon: Bot },
  { key: "assets", label: "Assets & Infrastructure", icon: Server },
  { key: "vulnerabilities", label: "Vulnerabilities", icon: ShieldCheck },
  { key: "reports", label: "Security Reports", icon: FileBarChart2 },
  { key: "integrations", label: "Integrations", icon: Blocks },
];

const MANAGEMENT_NAV: NavItem[] = [
  { key: "policies", label: "Security Policies", icon: SlidersHorizontal },
  { key: "team", label: "Team & Organizations", icon: Building2 },
  { key: "audit-logs", label: "Audit Logs", icon: ScrollText },
  { key: "settings", label: "Settings", icon: Settings },
];

interface SidebarProps {
  activeRoute: NavRouteKey;
  onNavigate: (route: NavRouteKey) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  onOpenCreateOrg: () => void;
  onOpenNotifications: () => void;
  unreadNotificationCount: number;
}

export function Sidebar({
  activeRoute,
  onNavigate,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  onOpenCreateOrg,
  onOpenNotifications,
  unreadNotificationCount,
}: SidebarProps) {
  const { user, organizations, activeOrg, setActiveOrgId, signOut } = useAuth();
  const [orgMenuOpen, setOrgMenuOpen] = useState(false);

  const handleSelectNav = (route: NavRouteKey) => {
    onNavigate(route);
    onCloseMobile();
  };

  const renderNavSection = (title: string, items: NavItem[]) => (
    <div className="space-y-1">
      {!collapsed && (
        <div className="px-3 pb-1 text-[10px] font-semibold tracking-wider text-[#747474] uppercase">
          {title}
        </div>
      )}
      {items.map((item) => {
        const Icon = item.icon;
        const active = activeRoute === item.key;
        return (
          <button
            key={item.key}
            type="button"
            title={collapsed ? item.label : undefined}
            onClick={() => handleSelectNav(item.key)}
            className={cn(
              "group flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-left text-[13px] font-medium transition-colors cursor-pointer",
              active
                ? "bg-[#191919] text-[#F5F5F5] border border-[#2A2A2A]"
                : "text-[#A0A0A0] border border-transparent hover:bg-[#111111] hover:text-[#F5F5F5]",
              collapsed && "justify-center px-2"
            )}
          >
            <Icon
              className={cn(
                "h-4 w-4 shrink-0 transition-colors",
                active ? "text-[#22E06A]" : "text-[#747474] group-hover:text-[#A0A0A0]"
              )}
            />
            {!collapsed && (
              <>
                <span className="min-w-0 flex-1 truncate">{item.label}</span>
                {item.phaseBadge && (
                  <span className="rounded border border-[#2A2A2A] bg-[#050505] px-1.5 py-0.5 font-mono text-[10px] text-[#747474]">
                    {item.phaseBadge}
                  </span>
                )}
              </>
            )}
          </button>
        );
      })}
    </div>
  );

  const sidebarContent = (
    <aside
      className={cn(
        "flex h-full flex-col border-r border-[#2A2A2A] bg-[#0A0A0A] transition-all duration-200",
        collapsed ? "w-[68px]" : "w-64"
      )}
    >
      {/* Header / Brand */}
      <div className="flex h-14 items-center justify-between border-b border-[#2A2A2A] px-3">
        <div className="flex items-center gap-2.5 overflow-hidden">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md border border-[#22E06A]/35 bg-[#111111]">
            <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none">
              <path
                d="M12 2.5L20 6.5V12.5C20 17.2 16.6 20.9 12 22C7.4 20.9 4 17.2 4 12.5V6.5L12 2.5Z"
                stroke="#22E06A"
                strokeWidth="1.8"
              />
              <path
                d="M9 12L11.2 14.2L15.5 9.8"
                stroke="#22E06A"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="text-sm font-semibold tracking-tight text-[#F5F5F5]">
                  Raktrix
                </span>
                <span className="rounded bg-[#22E06A]/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-[#22E06A]">
                  CTRL
                </span>
              </div>
              <p className="truncate text-[10px] text-[#747474]">Security Command</p>
            </div>
          )}
        </div>

        <button
          type="button"
          onClick={onToggleCollapse}
          className="hidden rounded p-1 text-[#747474] transition hover:bg-[#191919] hover:text-[#F5F5F5] lg:inline-flex cursor-pointer"
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
        >
          {collapsed ? (
            <ChevronsRight className="h-4 w-4" />
          ) : (
            <ChevronsLeft className="h-4 w-4" />
          )}
        </button>

        <button
          type="button"
          onClick={onCloseMobile}
          className="rounded p-1 text-[#747474] hover:bg-[#191919] hover:text-[#F5F5F5] lg:hidden"
          aria-label="Close navigation"
        >
          <X className="h-4 w-4" />
        </button>
      </div>

      {/* Workspace / Organization Switcher */}
      <div className="relative border-b border-[#2A2A2A] p-2.5">
        <button
          type="button"
          onClick={() => !collapsed && setOrgMenuOpen((prev) => !prev)}
          title={activeOrg ? activeOrg.name : "Select organization"}
          className={cn(
            "flex w-full items-center gap-2.5 rounded-md border border-[#2A2A2A] bg-[#111111] px-2.5 py-2 text-left transition hover:border-[#3A3A3A] cursor-pointer",
            collapsed && "justify-center px-2"
          )}
        >
          <div className="flex h-6 w-6 shrink-0 items-center justify-center rounded bg-[#191919] font-mono text-xs font-semibold text-[#22E06A]">
            {activeOrg ? activeOrg.name.slice(0, 2).toUpperCase() : "--"}
          </div>
          {!collapsed && (
            <>
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-[#F5F5F5]">
                  {activeOrg ? activeOrg.name : "No Organization"}
                </p>
                <p className="truncate font-mono text-[10px] text-[#747474]">
                  {activeOrg ? ROLE_LABELS[activeOrg.role] : "Create workspace"}
                </p>
              </div>
              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-[#747474]" />
            </>
          )}
        </button>

        {orgMenuOpen && !collapsed && (
          <div className="absolute left-2.5 right-2.5 top-[calc(100%-4px)] z-30 rounded-md border border-[#2A2A2A] bg-[#191919] p-1.5 shadow-xl shadow-black/60">
            <div className="px-2 py-1 text-[10px] font-semibold tracking-wider text-[#747474] uppercase">
              Workspaces
            </div>
            <div className="max-h-44 space-y-0.5 overflow-y-auto">
              {organizations.map((org) => (
                <button
                  key={org.id}
                  type="button"
                  onClick={() => {
                    setActiveOrgId(org.id);
                    setOrgMenuOpen(false);
                  }}
                  className="flex w-full items-center justify-between rounded px-2 py-1.5 text-left text-xs text-[#F5F5F5] hover:bg-[#111111] cursor-pointer"
                >
                  <span className="truncate">{org.name}</span>
                  {activeOrg?.id === org.id && (
                    <Check className="h-3.5 w-3.5 shrink-0 text-[#22E06A]" />
                  )}
                </button>
              ))}
            </div>
            <div className="mt-1 border-t border-[#2A2A2A] pt-1">
              <button
                type="button"
                onClick={() => {
                  setOrgMenuOpen(false);
                  onOpenCreateOrg();
                }}
                className="flex w-full items-center gap-1.5 rounded px-2 py-1.5 text-xs font-medium text-[#22E06A] hover:bg-[#111111] cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" />
                Create Organization
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Navigation Sections */}
      <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4">
        {renderNavSection("Main Sidebar", MAIN_NAV)}
        {renderNavSection("Management", MANAGEMENT_NAV)}
      </nav>

      {/* Notification & User Footer */}
      <div className="border-t border-[#2A2A2A] p-2.5 space-y-2">
        <button
          type="button"
          onClick={() => {
            onOpenNotifications();
            onCloseMobile();
          }}
          title="Security & Audit Notifications"
          className={cn(
            "flex w-full items-center gap-2.5 rounded-md border border-[#2A2A2A] bg-[#111111] px-2.5 py-1.5 text-xs text-[#A0A0A0] hover:border-[#3A3A3A] hover:text-[#F5F5F5] cursor-pointer",
            collapsed && "justify-center px-2"
          )}
        >
          <Bell className="h-3.5 w-3.5 shrink-0 text-[#22E06A]" />
          {!collapsed && (
            <>
              <span className="flex-1 text-left">Notifications</span>
              <Badge tone={unreadNotificationCount > 0 ? "high" : "neutral"}>
                {unreadNotificationCount}
              </Badge>
            </>
          )}
        </button>

        <div
          className={cn(
            "flex items-center gap-2.5 rounded-md px-2 py-1.5",
            collapsed && "justify-center px-0"
          )}
        >
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-[#2A2A2A] bg-[#191919] font-mono text-xs text-[#F5F5F5]">
            {(user?.full_name || user?.email || "U").slice(0, 1).toUpperCase()}
          </div>
          {!collapsed && (
            <>
              <div className="min-w-0 flex-1">
                <p className="truncate text-xs font-medium text-[#F5F5F5]">
                  {user?.full_name || "Security User"}
                </p>
                <p className="truncate font-mono text-[10px] text-[#747474]">
                  {user?.email}
                </p>
              </div>
              <button
                type="button"
                onClick={() => void signOut()}
                title="Sign out"
                className="rounded p-1.5 text-[#747474] transition hover:bg-[#191919] hover:text-[#FF4D5A] cursor-pointer"
                aria-label="Sign out"
              >
                <LogOut className="h-3.5 w-3.5" />
              </button>
            </>
          )}
        </div>
      </div>
    </aside>
  );

  return (
    <>
      <div className="hidden h-screen shrink-0 lg:block">{sidebarContent}</div>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={onCloseMobile} />
          <div className="relative z-50 h-full">{sidebarContent}</div>
        </div>
      )}
    </>
  );
}
