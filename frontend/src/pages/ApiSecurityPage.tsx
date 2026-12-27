import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Activity, Copy, KeyRound, Plus, ShieldCheck, Trash2 } from "lucide-react";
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
import type { BackendServiceItem, EventSeverity, SecurityEventItem } from "@/types/api";

const SEV_TONE: Record<EventSeverity, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

export function ApiSecurityPage({ onChanged }: { onChanged: () => void }) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [services, setServices] = useState<BackendServiceItem[]>([]);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [auditingId, setAuditingId] = useState<string | null>(null);

  const [modalOpen, setModalOpen] = useState(false);
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [environment, setEnvironment] = useState("production");
  const [framework, setFramework] = useState("fastapi");
  const [submitting, setSubmitting] = useState(false);
  const [issuedKey, setIssuedKey] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const [svcs, evs] = await Promise.all([
        api.listBackendServices(activeOrg.id),
        api.listApiEvents(activeOrg.id),
      ]);
      setServices(svcs);
      setEvents(evs);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load API Security module",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg, pushToast]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  if (!activeOrg) return null;

  const canWrite = canWriteAssets(activeOrg.role);
  const canDelete = canDeleteAssets(activeOrg.role);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      const created = await api.registerBackendService(activeOrg.id, {
        name: name.trim(),
        base_url: baseUrl.trim(),
        environment,
        framework,
      });
      setIssuedKey(created.ingest_key);
      setModalOpen(false);
      setName("");
      setBaseUrl("");
      await loadAll();
      onChanged();
      pushToast({ kind: "success", title: `Registered API "${created.name}"` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to register service",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleAuditHeaders = async (svc: BackendServiceItem) => {
    setAuditingId(svc.id);
    try {
      const updated = await api.auditServiceHeaders(activeOrg.id, svc.id);
      setServices((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
      pushToast({
        kind: "info",
        title: `Header posture audit: ${String(updated.security_posture_json?.status || "done")}`,
      });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Header audit failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setAuditingId(null);
    }
  };

  const handleDelete = async (svc: BackendServiceItem) => {
    try {
      await api.deleteBackendService(activeOrg.id, svc.id);
      setServices((prev) => prev.filter((s) => s.id !== svc.id));
      pushToast({ kind: "info", title: `Removed service "${svc.name}"` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to remove service",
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
              <Activity className="h-4 w-4 text-[#22E06A]" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                Backend Telemetry SDK & Behavioral API Security
              </h2>
              <p className="mt-0.5 text-xs text-[#A0A0A0]">
                Attach <span className="font-mono text-[#22E06A]">RaktrixSecurityMiddleware</span>{" "}
                to FastAPI apps to detect auth bursts, endpoint probing, injection URIs, and
                insecure CORS without logging request secrets.
              </p>
            </div>
          </div>
          {canWrite && (
            <Button size="sm" onClick={() => setModalOpen(true)}>
              <Plus className="h-3.5 w-3.5" />
              Register API Service
            </Button>
          )}
        </CardContent>
      </Card>

      {issuedKey && (
        <Card elevated>
          <CardHeader>
            <div className="flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-[#22E06A]" />
              <h3 className="text-sm font-semibold text-[#F5F5F5]">
                One-Time SDK Ingest Key (Save Securely Now)
              </h3>
            </div>
            <Button size="sm" variant="secondary" onClick={() => setIssuedKey(null)}>
              Dismiss
            </Button>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex items-center justify-between gap-2 rounded-md border border-[#2A2A2A] bg-[#050505] p-3 font-mono text-[#22E06A]">
              <span className="truncate">{issuedKey}</span>
              <button
                type="button"
                onClick={() => {
                  void navigator.clipboard.writeText(issuedKey);
                  pushToast({ kind: "success", title: "Copied ingest key" });
                }}
                className="shrink-0 rounded p-1 text-[#A0A0A0] hover:bg-[#191919] hover:text-[#F5F5F5] cursor-pointer"
                aria-label="Copy key"
              >
                <Copy className="h-3.5 w-3.5" />
              </button>
            </div>
            <pre className="overflow-x-auto rounded-md border border-[#2A2A2A] bg-[#050505] p-3 font-mono text-[11px] text-[#A0A0A0]">
{`from raktrix_sdk import RaktrixSecurityMiddleware
app.add_middleware(RaktrixSecurityMiddleware, control_plane_url="http://localhost:8000/api/v1", ingest_key="${issuedKey}")`}
            </pre>
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader>
          <h3 className="text-sm font-semibold text-[#F5F5F5]">
            Monitored Services ({services.length})
          </h3>
        </CardHeader>
        {services.length === 0 ? (
          <CardContent className="py-10 text-center text-xs text-[#A0A0A0]">
            No backend APIs registered yet.
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Service</th>
                  <th className="px-4 py-2.5 font-medium">Framework / Key</th>
                  <th className="px-4 py-2.5 font-medium">Requests / Auth Fails</th>
                  <th className="px-4 py-2.5 font-medium">Header Posture</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {services.map((svc) => (
                  <tr key={svc.id} className="hover:bg-[#191919]/40">
                    <td className="px-4 py-3">
                      <p className="font-medium text-[#F5F5F5]">{svc.name}</p>
                      <p className="font-mono text-[11px] text-[#747474]">{svc.base_url}</p>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-[#A0A0A0]">
                      {svc.framework} • {svc.ingest_key_prefix}…
                    </td>
                    <td className="px-4 py-3 font-mono text-[#F5F5F5]">
                      {svc.request_volume_total} / {svc.auth_failures_total}
                    </td>
                    <td className="px-4 py-3">
                      <Badge
                        tone={
                          svc.security_posture_json?.status === "audited"
                            ? "resolved"
                            : "neutral"
                        }
                      >
                        {String(svc.security_posture_json?.status || svc.status)}
                      </Badge>
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={auditingId === svc.id}
                          onClick={() => void handleAuditHeaders(svc)}
                        >
                          <ShieldCheck className="h-3 w-3" />
                          Audit Headers
                        </Button>
                        {canDelete && (
                          <button
                            type="button"
                            onClick={() => void handleDelete(svc)}
                            className="rounded p-1.5 text-[#747474] hover:bg-[#FF4D5A]/15 hover:text-[#FF4D5A] cursor-pointer"
                            aria-label={`Remove ${svc.name}`}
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

      <Card>
        <CardHeader>
          <h3 className="text-sm font-semibold text-[#F5F5F5]">
            API Runtime Security Signals ({events.length})
          </h3>
        </CardHeader>
        {events.length === 0 ? (
          <CardContent className="py-10 text-center text-xs text-[#A0A0A0]">
            No runtime API attack indicators recorded yet.
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Severity</th>
                  <th className="px-4 py-2.5 font-medium">Signal</th>
                  <th className="px-4 py-2.5 font-medium">Source IP</th>
                  <th className="px-4 py-2.5 font-medium">Observed</th>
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
                    <td className="px-4 py-3 font-mono text-[#A0A0A0]">
                      {ev.source_ip || "—"}
                    </td>
                    <td className="px-4 py-3 font-mono text-[#747474]">
                      {formatRelativeTime(ev.occurred_at)}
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
        title="Register Backend API Service"
        description="Generates a scoped SHA-256 hashed telemetry key for RaktrixSecurityMiddleware."
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs text-[#A0A0A0]">Service Name</label>
            <Input
              required
              placeholder="Checkout Core API"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <label className="text-xs text-[#A0A0A0]">Base URL</label>
            <Input
              required
              type="url"
              placeholder="https://api.example.com"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              className="font-mono text-xs"
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Environment</label>
              <Select aria-label="Service environment" value={environment} onChange={(e) => setEnvironment(e.target.value)}>
                <option value="production">Production</option>
                <option value="staging">Staging</option>
                <option value="development">Development</option>
              </Select>
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Framework</label>
              <Select aria-label="Service framework" value={framework} onChange={(e) => setFramework(e.target.value)}>
                <option value="fastapi">FastAPI</option>
                <option value="django">Django</option>
                <option value="express">Express / Node</option>
                <option value="go">Go</option>
              </Select>
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" loading={submitting}>
              Register & Issue Key
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
