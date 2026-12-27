import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Activity, Database, Lock, Plus, RefreshCw, ShieldAlert, Trash2 } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Input, Select } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { canDeleteAssets, canWriteAssets, formatRelativeTime } from "@/lib/utils";
import type {
  DatabaseConnectionItem,
  DatabaseEngine,
  EventSeverity,
  InvestigationStatus,
  SecurityEventItem,
} from "@/types/api";

const SEV_TONE: Record<EventSeverity, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

export function DatabaseSecurityPage({ onChanged }: { onChanged: () => void }) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [connections, setConnections] = useState<DatabaseConnectionItem[]>([]);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [probingId, setProbingId] = useState<string | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [name, setName] = useState("");
  const [engine, setEngine] = useState<DatabaseEngine>("postgresql");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("5432");
  const [databaseName, setDatabaseName] = useState("");
  const [readonlyUser, setReadonlyUser] = useState("raktrix_ro");
  const [credentialRef, setCredentialRef] = useState("agent-local://postgres/readonly");
  const [monitoringMode, setMonitoringMode] = useState<"customer_agent" | "control_plane_probe">(
    "customer_agent"
  );
  const [submitting, setSubmitting] = useState(false);

  const loadData = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const [conns, evs] = await Promise.all([
        api.listDatabaseConnections(activeOrg.id),
        api.listDatabaseEvents(activeOrg.id),
      ]);
      setConnections(conns);
      setEvents(evs);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load Database Security",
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

  const canWrite = canWriteAssets(activeOrg.role);
  const canDelete = canDeleteAssets(activeOrg.role);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await api.registerDatabaseConnection(activeOrg.id, {
        name: name.trim(),
        engine,
        host: host.trim(),
        port: Number(port) || 5432,
        database_name: databaseName.trim(),
        readonly_username: readonlyUser.trim(),
        ssl_mode: "require",
        credential_ref: credentialRef.trim(),
        monitoring_mode: monitoringMode,
      });
      pushToast({ kind: "success", title: `Registered database "${name.trim()}"` });
      setModalOpen(false);
      setName("");
      setHost("");
      setDatabaseName("");
      await loadData();
      onChanged();
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Database registration rejected",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleProbe = async (conn: DatabaseConnectionItem) => {
    setProbingId(conn.id);
    try {
      const updated = await api.probeDatabaseConnection(activeOrg.id, conn.id);
      setConnections((prev) => prev.map((c) => (c.id === updated.id ? updated : c)));
      pushToast({
        kind: updated.status === "active" ? "success" : "info",
        title: `Probe finished: ${updated.status}`,
      });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Database probe failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setProbingId(null);
    }
  };

  const handleDelete = async (conn: DatabaseConnectionItem) => {
    try {
      await api.deleteDatabaseConnection(activeOrg.id, conn.id);
      setConnections((prev) => prev.filter((c) => c.id !== conn.id));
      pushToast({ kind: "info", title: `Removed database "${conn.name}"` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to remove database",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  const handleEventStatus = async (ev: SecurityEventItem, st: InvestigationStatus) => {
    try {
      const updated = await api.updateSecurityEventStatus(activeOrg.id, ev.id, st);
      setEvents((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      pushToast({ kind: "success", title: `Event marked as ${st}` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Unable to update event status",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-28" />
        <Skeleton className="h-64" />
      </div>
    );
  }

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
                Read-Only PostgreSQL Security & Audit Telemetry
              </h2>
              <p className="mt-0.5 text-xs text-[#A0A0A0]">
                Database passwords are never stored in Raktrix or exposed to browsers. Register
                connections with <span className="font-mono">env:</span> or{" "}
                <span className="font-mono">agent-local://</span> secret references.
              </p>
            </div>
          </div>
          {canWrite && (
            <Button size="sm" onClick={() => setModalOpen(true)}>
              <Plus className="h-3.5 w-3.5" />
              Connect Database
            </Button>
          )}
        </CardContent>
      </Card>

      {/* Connected Databases */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <Database className="h-4 w-4 text-[#22E06A]" />
            <h3 className="text-sm font-semibold text-[#F5F5F5]">
              Monitored Databases ({connections.length})
            </h3>
          </div>
        </CardHeader>
        {connections.length === 0 ? (
          <CardContent className="py-10 text-center text-xs text-[#A0A0A0]">
            No database monitoring targets registered yet.
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Name & Engine</th>
                  <th className="px-4 py-2.5 font-medium">Endpoint</th>
                  <th className="px-4 py-2.5 font-medium">Secret Ref</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {connections.map((conn) => (
                  <tr key={conn.id} className="hover:bg-[#191919]/40">
                    <td className="px-4 py-3">
                      <p className="font-medium text-[#F5F5F5]">{conn.name}</p>
                      <p className="font-mono text-[11px] uppercase text-[#22E06A]">
                        {conn.engine} • ro:{conn.readonly_username}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono text-[#A0A0A0]">
                      {conn.host}:{conn.port}/{conn.database_name}
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-[#747474]">
                      {conn.credential_ref}
                    </td>
                    <td className="px-4 py-3">
                      <Badge
                        tone={
                          conn.status === "active"
                            ? "resolved"
                            : conn.status === "unreachable"
                              ? "high"
                              : "neutral"
                        }
                      >
                        {conn.status}
                      </Badge>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={probingId === conn.id}
                          onClick={() => void handleProbe(conn)}
                        >
                          <RefreshCw className="h-3 w-3" />
                          Probe
                        </Button>
                        {canDelete && (
                          <button
                            type="button"
                            onClick={() => void handleDelete(conn)}
                            className="rounded p-1.5 text-[#747474] hover:bg-[#FF4D5A]/15 hover:text-[#FF4D5A] cursor-pointer"
                            aria-label={`Remove ${conn.name}`}
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      {/* Database Security Events */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[#FF4D5A]" />
            <h3 className="text-sm font-semibold text-[#F5F5F5]">
              Database Security Alerts & Audit Anomalies ({events.length})
            </h3>
          </div>
          <Badge tone="info">
            <Activity className="h-3 w-3" />
            Deterministic Rule Engine
          </Badge>
        </CardHeader>
        {events.length === 0 ? (
          <CardContent className="py-10 text-center text-xs text-[#A0A0A0]">
            No suspicious queries, privilege escalations, or auth anomalies reported.
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Severity</th>
                  <th className="px-4 py-2.5 font-medium">Detection</th>
                  <th className="px-4 py-2.5 font-medium">Actor / IP</th>
                  <th className="px-4 py-2.5 font-medium">Observed</th>
                  <th className="px-4 py-2.5 font-medium">Triage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {events.map((ev) => (
                  <tr key={ev.id}>
                    <td className="px-4 py-3">
                      <Badge tone={SEV_TONE[ev.severity]}>{ev.severity.toUpperCase()}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-medium text-[#F5F5F5]">{ev.title}</p>
                      <p className="font-mono text-[11px] text-[#747474]">{ev.event_type}</p>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-[#A0A0A0]">
                      {ev.actor || "unknown"} {ev.source_ip ? `(${ev.source_ip})` : ""}
                    </td>
                    <td className="px-4 py-3 font-mono text-[#747474]">
                      {formatRelativeTime(ev.occurred_at)}
                    </td>
                    <td className="px-4 py-3">
                      <Select
                        aria-label="Database event investigation status"
                        value={ev.investigation_status}
                        onChange={(e) =>
                          void handleEventStatus(ev, e.target.value as InvestigationStatus)
                        }
                        className="w-36 py-1 text-xs"
                      >
                        <option value="open">Open</option>
                        <option value="investigating">Investigating</option>
                        <option value="resolved">Resolved</option>
                        <option value="dismissed">Dismissed</option>
                      </Select>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Register Monitored Database"
        description="Store secret references only; never paste raw passwords or DSN credentials."
      >
        <form onSubmit={handleRegister} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Connection Name</label>
              <Input
                required
                placeholder="Production Billing DB"
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Engine</label>
              <Select
                aria-label="Database engine"
                value={engine}
                onChange={(e) => setEngine(e.target.value as DatabaseEngine)}
              >
                <option value="postgresql">PostgreSQL (Active)</option>
                <option value="mysql">MySQL (Planned)</option>
                <option value="mongodb">MongoDB (Planned)</option>
                <option value="redis">Redis (Planned)</option>
              </Select>
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-3">
            <div className="space-y-1.5 sm:col-span-2">
              <label className="text-xs text-[#A0A0A0]">Host</label>
              <Input
                required
                placeholder="pg-prod.internal"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Port</label>
              <Input
                required
                type="number"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Database Name</label>
              <Input
                required
                placeholder="app_production"
                value={databaseName}
                onChange={(e) => setDatabaseName(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Read-Only Role</label>
              <Input
                required
                value={readonlyUser}
                onChange={(e) => setReadonlyUser(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Credential Reference</label>
              <Input
                required
                placeholder="env:PROD_PG_RO_DSN or agent-local://pg"
                value={credentialRef}
                onChange={(e) => setCredentialRef(e.target.value)}
                className="font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Monitoring Mode</label>
              <Select
                aria-label="Database monitoring mode"
                value={monitoringMode}
                onChange={(e) =>
                  setMonitoringMode(
                    e.target.value as "customer_agent" | "control_plane_probe"
                  )
                }
              >
                <option value="customer_agent">Customer Agent (Recommended)</option>
                <option value="control_plane_probe">Control Plane Read-Only Probe</option>
              </Select>
            </div>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" loading={submitting}>
              Register Database
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
