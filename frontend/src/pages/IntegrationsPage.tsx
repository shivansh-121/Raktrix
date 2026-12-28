import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Blocks, Copy, KeyRound, Lock, Plus, Server, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { canManageOrg, formatRelativeTime } from "@/lib/utils";
import type { AgentEnrollmentCreated, AgentItem, ModuleStatusItem } from "@/types/api";

export function IntegrationsPage() {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [modules, setModules] = useState<ModuleStatusItem[]>([]);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [loading, setLoading] = useState(true);

  const [label, setLabel] = useState("");
  const [creatingToken, setCreatingToken] = useState(false);
  const [issuedEnrollment, setIssuedEnrollment] = useState<AgentEnrollmentCreated | null>(null);

  const loadData = useCallback(async () => {
    if (!activeOrg) {
      setLoading(false);
      return;
    }
    setLoading(true);
    try {
      const [mods, agts] = await Promise.all([
        api.getModulesStatus(activeOrg.id),
        api.listAgents(activeOrg.id),
      ]);
      setModules(mods);
      setAgents(agts);
    } catch (err) {
      setModules([]);
      setAgents([]);
      pushToast({
        kind: "error",
        title: "Failed to load integrations",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg, pushToast]);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  if (!activeOrg) return null;

  const isAdmin = canManageOrg(activeOrg.role);

  const handleCreateToken = async (e: FormEvent) => {
    e.preventDefault();
    setCreatingToken(true);
    try {
      const created = await api.createAgentEnrollment(activeOrg.id, {
        label: label.trim(),
        expires_in_hours: 24,
      });
      setIssuedEnrollment(created);
      setLabel("");
      pushToast({ kind: "success", title: "Single-use agent enrollment token generated" });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to generate token",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setCreatingToken(false);
    }
  };

  const handleRevoke = async (agent: AgentItem) => {
    try {
      const updated = await api.revokeAgent(activeOrg.id, agent.id);
      setAgents((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      pushToast({ kind: "info", title: `Revoked agent "${agent.name}"` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to revoke agent",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  return (
    <div className="space-y-6">
      <Card>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#22E06A]/30 bg-[#191919]">
              <Lock className="h-4 w-4 text-[#22E06A]" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                Hybrid Cloud & Customer-Side Security Agents
              </h2>
              <p className="mt-0.5 text-xs text-[#A0A0A0]">
                Customer agents run locally, enforce Ed25519-signed configurations, redact secrets
                before egress, and communicate strictly over outbound authenticated channels.
              </p>
            </div>
          </div>
          <Badge tone="resolved">Ed25519 Signed Configs</Badge>
        </CardContent>
      </Card>

      {/* Customer Agent Onboarding & Inventory */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-[#22E06A]" />
            <h3 className="text-sm font-semibold text-[#F5F5F5]">
              Customer Security Agents ({agents.length})
            </h3>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          {isAdmin && (
            <form onSubmit={handleCreateToken} className="flex flex-col gap-2.5 sm:flex-row">
              <Input
                required
                minLength={2}
                placeholder="Agent label (e.g. prod-vpc-east-scanner)"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                className="flex-1"
              />
              <Button type="submit" size="md" loading={creatingToken}>
                <Plus className="h-3.5 w-3.5" />
                Issue Enrollment Token
              </Button>
            </form>
          )}

          {issuedEnrollment && (
            <div className="rounded-md border border-[#22E06A]/35 bg-[#0A0A0A] p-4 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <span className="flex items-center gap-1.5 font-semibold text-[#22E06A]">
                  <KeyRound className="h-3.5 w-3.5" />
                  Single-Use Enrollment Token ({issuedEnrollment.label})
                </span>
                <button
                  type="button"
                  onClick={() => setIssuedEnrollment(null)}
                  className="text-[#747474] hover:text-[#F5F5F5] cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
              <div className="flex items-center justify-between rounded border border-[#2A2A2A] bg-[#050505] px-3 py-2 font-mono text-[#F5F5F5]">
                <span className="truncate">{issuedEnrollment.enrollment_token}</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(issuedEnrollment.enrollment_token);
                    pushToast({ kind: "success", title: "Copied enrollment token" });
                  }}
                  className="ml-2 rounded p-1 text-[#A0A0A0] hover:text-[#22E06A] cursor-pointer"
                >
                  <Copy className="h-3.5 w-3.5" />
                </button>
              </div>
            </div>
          )}

          {agents.length === 0 ? (
            <p className="py-4 text-center text-xs text-[#747474]">
              No customer-side agents enrolled yet.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                  <tr>
                    <th className="px-3 py-2 font-medium">Agent</th>
                    <th className="px-3 py-2 font-medium">Host / Platform</th>
                    <th className="px-3 py-2 font-medium">Key Prefix</th>
                    <th className="px-3 py-2 font-medium">Status</th>
                    <th className="px-3 py-2 font-medium">Heartbeat</th>
                    <th className="px-3 py-2 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A2A2A]/70">
                  {agents.map((ag) => (
                    <tr key={ag.id}>
                      <td className="px-3 py-2.5 font-medium text-[#F5F5F5]">{ag.name}</td>
                      <td className="px-3 py-2.5 font-mono text-[#A0A0A0]">
                        {ag.hostname} ({ag.os_platform})
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#747474]">
                        {ag.api_key_prefix}…
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge tone={ag.status === "active" ? "resolved" : "critical"}>
                          {ag.status}
                        </Badge>
                      </td>
                      <td className="px-3 py-2.5 font-mono text-[#747474]">
                        {formatRelativeTime(ag.last_heartbeat_at)}
                      </td>
                      <td className="px-3 py-2.5 text-right">
                        {isAdmin && ag.status !== "revoked" && (
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => void handleRevoke(ag)}
                          >
                            Revoke
                          </Button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </CardContent>
      </Card>

      {/* Module Readiness Grid */}
      {loading ? (
        <div className="grid gap-4 md:grid-cols-2">
          <Skeleton className="h-32" />
          <Skeleton className="h-32" />
        </div>
      ) : (
        <div className="grid gap-4 md:grid-cols-2">
          {modules.map((mod) => {
            const isActive = mod.status === "active";
            return (
              <Card key={mod.key} elevated={isActive}>
                <CardHeader>
                  <div className="flex items-center gap-2">
                    {isActive ? (
                      <ShieldCheck className="h-4 w-4 text-[#22E06A]" />
                    ) : (
                      <Blocks className="h-4 w-4 text-[#747474]" />
                    )}
                    <h3 className="text-sm font-semibold text-[#F5F5F5]">{mod.name}</h3>
                  </div>
                  <Badge tone={isActive ? "resolved" : "neutral"}>
                    {isActive ? "Active" : mod.status.replace("_", " ")}
                  </Badge>
                </CardHeader>
                <CardContent className="space-y-3">
                  <p className="text-xs text-[#A0A0A0]">{mod.summary}</p>
                  <div className="flex items-center justify-between border-t border-[#2A2A2A] pt-3 font-mono text-[11px] text-[#747474]">
                    <span>Key: {mod.key}</span>
                    <span>Roadmap: {mod.phase}</span>
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
