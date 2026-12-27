import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bot,
  Clock,
  Database,
  FolderGit2,
  Plus,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { ApiError, api } from "@/lib/api";
import {
  ASSET_TYPE_LABELS,
  canWriteAssets,
  CRITICALITY_COLOR,
  formatRelativeTime,
  formatUtcDate,
} from "@/lib/utils";
import type { AssetType, NavRouteKey, OverviewResponse } from "@/types/api";

const TYPE_ICONS: Record<AssetType, typeof Server> = {
  repository: FolderGit2,
  database: Database,
  backend_service: Server,
  api: Activity,
  ai_application: Bot,
};

interface OverviewPageProps {
  refreshSignal: number;
  onNavigate: (route: NavRouteKey) => void;
  onOpenRegisterAsset: () => void;
}

export function OverviewPage({
  refreshSignal,
  onNavigate,
  onOpenRegisterAsset,
}: OverviewPageProps) {
  const { activeOrg } = useAuth();
  const [data, setData] = useState<OverviewResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchOverview = useCallback(async () => {
    if (!activeOrg) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.getOverview(activeOrg.id);
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load overview metrics");
    } finally {
      setLoading(false);
    }
  }, [activeOrg]);

  useEffect(() => {
    void fetchOverview();
  }, [fetchOverview, refreshSignal]);

  if (!activeOrg) {
    return (
      <Card>
        <CardContent className="py-12 text-center">
          <p className="text-sm text-[#A0A0A0]">
            Create or select an organization workspace to view your security posture.
          </p>
        </CardContent>
      </Card>
    );
  }

  if (loading) {
    return (
      <div className="space-y-6">
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-6">
          {Array.from({ length: 6 }).map((_, idx) => (
            <Skeleton key={idx} className="h-24" />
          ))}
        </div>
        <div className="grid gap-4 lg:grid-cols-2">
          <Skeleton className="h-72" />
          <Skeleton className="h-72" />
        </div>
        <Skeleton className="h-64" />
      </div>
    );
  }

  if (error || !data) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center gap-3 py-12 text-center">
          <p className="text-sm text-[#FF4D5A]">{error || "Overview unavailable"}</p>
          <Button variant="secondary" size="sm" onClick={() => void fetchOverview()}>
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </CardContent>
      </Card>
    );
  }

  const assetChartData = data.assets_by_type.map((item) => ({
    name: ASSET_TYPE_LABELS[item.asset_type].replace("GitHub ", ""),
    total: item.count,
    active: item.active_count,
  }));

  const criticalityChartData = data.assets_by_criticality.map((item) => ({
    name: item.criticality.toUpperCase(),
    count: item.count,
    color: CRITICALITY_COLOR[item.criticality],
  }));

  return (
    <div className="space-y-6">
      {/* Security Summary KPI Strip */}
      <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <Card
          elevated
          className={`p-4 ${
            data.security_posture_label.toLowerCase().includes("healthy")
              ? "border-[#22E06A]/35 bg-[#22E06A]/10"
              : "border-[#2A2A2A]"
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-[#A0A0A0] uppercase tracking-wider">
              Security Posture
            </span>
            <ShieldCheck className="h-4 w-4 text-[#22E06A]" />
          </div>
          <p className="mt-2 text-sm font-semibold text-[#F5F5F5]">
            {data.security_posture_label}
          </p>
          <p className="mt-1 text-[11px] text-[#747474]">
            Computed from live scan & incident state
          </p>
        </Card>

        <Card elevated className="border-[#22E06A]/30 bg-[#22E06A]/10 p-4">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-[#A0A0A0] uppercase tracking-wider">
              Monitored Assets
            </span>
            <Server className="h-4 w-4 text-[#22E06A]" />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-[#F5F5F5] tabular-nums">
            {data.total_assets}
          </p>
          <p className="mt-1 text-[11px] text-[#747474]">
            {data.active_assets} active connection{data.active_assets === 1 ? "" : "s"}
          </p>
        </Card>

        <Card
          elevated
          className={`p-4 ${
            data.critical_vulnerabilities > 0
              ? "border-[#FF4D5A]/40 bg-[#FF4D5A]/10"
              : "border-[#22E06A]/30 bg-[#22E06A]/10"
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-[#A0A0A0] uppercase tracking-wider">
              Critical Vulns
            </span>
            <ShieldAlert
              className={`h-4 w-4 ${
                data.critical_vulnerabilities > 0 ? "text-[#FF4D5A]" : "text-[#22E06A]"
              }`}
            />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-[#F5F5F5] tabular-nums">
            {data.critical_vulnerabilities}
          </p>
          <p className="mt-1 text-[11px] text-[#747474]">Verified scanner count</p>
        </Card>

        <Card
          elevated
          className={`p-4 ${
            data.high_vulnerabilities > 0
              ? "border-[#FF4D5A]/40 bg-[#FF4D5A]/10"
              : "border-[#22E06A]/30 bg-[#22E06A]/10"
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-[#A0A0A0] uppercase tracking-wider">
              High Severity
            </span>
            <ShieldAlert
              className={`h-4 w-4 ${
                data.high_vulnerabilities > 0 ? "text-[#FF4D5A]" : "text-[#22E06A]"
              }`}
            />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-[#F5F5F5] tabular-nums">
            {data.high_vulnerabilities}
          </p>
          <p className="mt-1 text-[11px] text-[#747474]">Verified scanner count</p>
        </Card>

        <Card
          elevated
          className={`p-4 ${
            data.open_incidents > 0
              ? "border-[#FF4D5A]/40 bg-[#FF4D5A]/10"
              : "border-[#22E06A]/30 bg-[#22E06A]/10"
          }`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-[#A0A0A0] uppercase tracking-wider">
              Incidents (Open / Res)
            </span>
            <Activity
              className={`h-4 w-4 ${
                data.open_incidents > 0 ? "text-[#FF4D5A]" : "text-[#22E06A]"
              }`}
            />
          </div>
          <p className="mt-2 font-mono text-2xl font-semibold text-[#F5F5F5] tabular-nums">
            {data.open_incidents} <span className="text-sm text-[#747474]">/ {data.resolved_incidents}</span>
          </p>
          <p className="mt-1 text-[11px] text-[#747474]">Correlated threats</p>
        </Card>

        <Card
          elevated
          className={`p-4 ${data.last_scan_at ? "border-[#22E06A]/30" : "border-[#2A2A2A]"}`}
        >
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-[#A0A0A0] uppercase tracking-wider">
              Last Scan
            </span>
            <Clock className="h-4 w-4 text-[#747474]" />
          </div>
          <p className="mt-2 font-mono text-sm font-semibold text-[#F5F5F5]">
            {data.last_scan_at ? formatRelativeTime(data.last_scan_at) : "No scans yet"}
          </p>
          <p className="mt-1 text-[11px] text-[#747474]">
            Repository & agent scan timestamp
          </p>
        </Card>
      </div>

      {/* Asset Health Breakdown Cards */}
      <div>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-xs font-semibold uppercase tracking-wider text-[#A0A0A0]">
            Asset Surface Health
          </h2>
          <button
            type="button"
            onClick={() => onNavigate("assets")}
            className="inline-flex min-h-7 items-center px-1.5 py-1 text-xs font-medium text-[#22E06A] hover:underline cursor-pointer"
          >
            Manage inventory →
          </button>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {data.assets_by_type.map((item) => {
            const Icon = TYPE_ICONS[item.asset_type];
            return (
              <Card key={item.asset_type} className="p-4 hover:border-[#3A3A3A]">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Icon className="h-4 w-4 text-[#22E06A]" />
                    <span className="text-xs font-medium text-[#F5F5F5]">
                      {ASSET_TYPE_LABELS[item.asset_type]}
                    </span>
                  </div>
                  <span className="font-mono text-base font-semibold text-[#F5F5F5] tabular-nums">
                    {item.count}
                  </span>
                </div>
                <div className="mt-3 flex items-center justify-between text-[11px] text-[#747474]">
                  <span>Active</span>
                  <span className="font-mono text-[#22E06A] tabular-nums">
                    {item.active_count} / {item.count}
                  </span>
                </div>
              </Card>
            );
          })}
        </div>
      </div>

      {/* Live 7-Day Threat & Audit Activity Chart */}
      <Card>
        <CardHeader>
          <div>
            <h3 className="text-sm font-semibold text-[#F5F5F5]">
              Threat & Control-Plane Activity (7 Days)
            </h3>
            <p className="text-xs text-[#747474]">
              Daily count of runtime security detections and audited workspace operations
            </p>
          </div>
          <Badge tone="resolved">Live DB Stream</Badge>
        </CardHeader>
        <CardContent className="h-52">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart
              data={data.threat_activity}
              margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
            >
              <CartesianGrid stroke="#2A2A2A" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="date"
                stroke="#747474"
                fontSize={11}
                tickLine={false}
                axisLine={false}
              />
              <YAxis
                allowDecimals={false}
                stroke="#747474"
                fontSize={11}
                tickLine={false}
                axisLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#0A0A0A",
                  borderColor: "#2A2A2A",
                  borderRadius: "6px",
                  fontSize: "12px",
                }}
              />
              <Area
                type="monotone"
                dataKey="security_events"
                name="Security Events"
                stroke="#FF4D5A"
                fill="#FF4D5A"
                fillOpacity={0.14}
              />
              <Area
                type="monotone"
                dataKey="audit_events"
                name="Audit Events"
                stroke="#22E06A"
                fill="#22E06A"
                fillOpacity={0.12}
              />
            </AreaChart>
          </ResponsiveContainer>
        </CardContent>
      </Card>

      {/* Real Inventory Charts or Onboarding Empty State */}
      {data.total_assets === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-lg border border-[#2A2A2A] bg-[#191919]">
              <Server className="h-5 w-5 text-[#22E06A]" />
            </div>
            <h3 className="text-sm font-semibold text-[#F5F5F5]">
              No infrastructure assets registered yet
            </h3>
            <p className="mt-1 max-w-md text-xs text-[#A0A0A0]">
              Register your GitHub repositories, PostgreSQL databases, backend APIs, or AI
              applications to establish tenant asset visibility before connecting scanners.
            </p>
            {canWriteAssets(activeOrg.role) && (
              <Button size="md" className="mt-4" onClick={onOpenRegisterAsset}>
                <Plus className="h-3.5 w-3.5" />
                Register First Asset
              </Button>
            )}
          </CardContent>
        </Card>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader>
              <div>
                <h3 className="text-sm font-semibold text-[#F5F5F5]">
                  Asset Inventory by Category
                </h3>
                <p className="text-xs text-[#747474]">
                  Live distribution from persistent tenant registry
                </p>
              </div>
              <Badge tone="resolved">Live DB Data</Badge>
            </CardHeader>
            <CardContent className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={assetChartData} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                  <CartesianGrid stroke="#2A2A2A" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="name"
                    stroke="#747474"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    stroke="#747474"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: "#191919" }}
                    contentStyle={{
                      backgroundColor: "#0A0A0A",
                      borderColor: "#2A2A2A",
                      borderRadius: "6px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="total" name="Registered" fill="#22E06A" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="active" name="Active" fill="#22E06A" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <div>
                <h3 className="text-sm font-semibold text-[#F5F5F5]">
                  Asset Criticality Breakdown
                </h3>
                <p className="text-xs text-[#747474]">
                  Business sensitivity across registered assets
                </p>
              </div>
              <Badge tone="info">Live DB Data</Badge>
            </CardHeader>
            <CardContent className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={criticalityChartData}
                  margin={{ top: 8, right: 8, left: -16, bottom: 0 }}
                >
                  <CartesianGrid stroke="#2A2A2A" strokeDasharray="3 3" vertical={false} />
                  <XAxis
                    dataKey="name"
                    stroke="#747474"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    stroke="#747474"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: "#191919" }}
                    contentStyle={{
                      backgroundColor: "#0A0A0A",
                      borderColor: "#2A2A2A",
                      borderRadius: "6px",
                      fontSize: "12px",
                    }}
                  />
                  <Bar dataKey="count" name="Assets" radius={[4, 4, 0, 0]}>
                    {criticalityChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </CardContent>
          </Card>
        </div>
      )}

      {/* Recent Audit & Control Plane Events + Module Readiness */}
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <div>
              <h3 className="text-sm font-semibold text-[#F5F5F5]">
                Recent Workspace Audit Events
              </h3>
              <p className="text-xs text-[#747474]">
                Immutable control-plane activity recorded for {data.organization_name}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("audit-logs")}
              className="inline-flex min-h-7 items-center px-1.5 py-1 text-xs font-medium text-[#22E06A] hover:underline cursor-pointer"
            >
              View audit log →
            </button>
          </CardHeader>
          <div className="overflow-x-auto">
            {data.recent_events.length === 0 ? (
              <div className="p-8 text-center text-xs text-[#747474]">
                No audit events recorded yet.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Action</th>
                    <th className="px-4 py-2.5 font-medium">Actor</th>
                    <th className="px-4 py-2.5 font-medium">Resource</th>
                    <th className="px-4 py-2.5 font-medium">Status</th>
                    <th className="px-4 py-2.5 font-medium">Timestamp</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A2A2A]/70">
                  {data.recent_events.map((ev) => (
                    <tr key={ev.id} className="hover:bg-[#191919]/50">
                      <td className="px-4 py-2.5 font-mono text-[#F5F5F5]">{ev.action}</td>
                      <td className="px-4 py-2.5 text-[#A0A0A0]">
                        {ev.actor_email || "system"}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[#A0A0A0]">
                        {ev.resource_type}
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge
                          tone={
                            ev.status === "success"
                              ? "resolved"
                              : ev.status === "denied"
                                ? "critical"
                                : "high"
                          }
                        >
                          {ev.status}
                        </Badge>
                      </td>
                      <td
                        className="px-4 py-2.5 font-mono text-[#747474]"
                        title={formatUtcDate(ev.created_at)}
                      >
                        {formatRelativeTime(ev.created_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <h3 className="text-sm font-semibold text-[#F5F5F5]">Platform Readiness</h3>
              <p className="text-xs text-[#747474]">Honest module activation status</p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("integrations")}
              className="inline-flex min-h-7 items-center px-1.5 py-1 text-xs font-medium text-[#22E06A] hover:underline cursor-pointer"
            >
              Details →
            </button>
          </CardHeader>
          <CardContent className="space-y-3">
            {data.modules.map((mod) => (
              <div
                key={mod.key}
                className="rounded-md border border-[#2A2A2A] bg-[#0A0A0A] p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-[#F5F5F5]">{mod.name}</span>
                  <Badge tone={mod.status === "active" ? "resolved" : "neutral"}>
                    {mod.phase}
                  </Badge>
                </div>
                <p className="mt-1 text-[11px] text-[#747474]">{mod.summary}</p>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
