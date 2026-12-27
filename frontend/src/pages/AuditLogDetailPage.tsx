import { useCallback, useEffect, useState } from "react";
import {
  ArrowLeft,
  Clock,
  FileJson,
  Fingerprint,
  Globe,
  ScrollText,
  ShieldAlert,
  User,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { ApiError, api } from "@/lib/api";
import { formatUtcDate } from "@/lib/utils";
import type { AuditLog } from "@/types/api";

interface AuditLogDetailPageProps {
  logId: string | null;
  onBack: () => void;
}

export function AuditLogDetailPage({ logId, onBack }: AuditLogDetailPageProps) {
  const { activeOrg } = useAuth();
  const [log, setLog] = useState<AuditLog | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadLog = useCallback(async () => {
    if (!activeOrg || !logId) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      setLog(await api.getAuditLog(activeOrg.id, logId));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load audit log");
    } finally {
      setLoading(false);
    }
  }, [activeOrg, logId]);

  useEffect(() => {
    void loadLog();
  }, [loadLog]);

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-40" />
        <Skeleton className="h-64" />
        <Skeleton className="h-72" />
      </div>
    );
  }

  if (error || !log) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center gap-4 py-12 text-center">
          <ScrollText className="h-8 w-8 text-[#747474]" />
          <div>
            <h2 className="text-sm font-semibold text-[#F5F5F5]">Audit log unavailable</h2>
            <p className="mt-1 text-xs text-[#A0A0A0]">{error || "No audit log selected"}</p>
          </div>
          <Button variant="secondary" size="sm" onClick={onBack}>
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to audit logs
          </Button>
        </CardContent>
      </Card>
    );
  }

  const statusTone =
    log.status === "success"
      ? "resolved"
      : log.status === "denied"
        ? "critical"
        : "high";
  const severityTone =
    log.severity === "critical"
      ? "critical"
      : log.severity === "high"
        ? "high"
        : log.severity === "medium"
          ? "medium"
          : "low";

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-4">
        <Button variant="secondary" size="sm" onClick={onBack}>
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to audit logs
        </Button>
        <div className="flex gap-2">
          <Badge tone={severityTone}>{log.severity} criticality</Badge>
          <Badge tone={statusTone}>{log.status}</Badge>
        </div>
      </div>

      <Card elevated>
        <CardHeader>
          <div className="min-w-0">
            <p className="text-[11px] font-medium uppercase tracking-wider text-[#747474]">
              Audit event
            </p>
            <h2 className="mt-1 truncate font-mono text-sm font-semibold text-[#F5F5F5]">
              {log.action}
            </h2>
          </div>
          <ScrollText className="h-5 w-5 text-[#22E06A]" />
        </CardHeader>
        <CardContent>
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <DetailField icon={Fingerprint} label="Event ID" value={log.id} mono />
            <DetailField icon={User} label="Actor" value={log.actor_email || "system"} />
            <DetailField icon={Clock} label="Timestamp (UTC)" value={formatUtcDate(log.created_at)} />
            <DetailField icon={Globe} label="Source IP" value={log.ip_address || "—"} mono />
            <DetailField
              icon={ShieldAlert}
              label="Criticality"
              value={log.severity.toUpperCase()}
            />
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader>
            <div>
              <h3 className="text-sm font-semibold text-[#F5F5F5]">Resource context</h3>
              <p className="mt-1 text-[11px] text-[#747474]">
                Object affected by this audit event
              </p>
            </div>
            <Fingerprint className="h-4 w-4 text-[#22E06A]" />
          </CardHeader>
          <CardContent className="space-y-4">
            <DetailRow label="Resource type" value={log.resource_type} />
            <DetailRow label="Resource ID" value={log.resource_id || "—"} mono />
            <DetailRow label="Organization ID" value={log.organization_id || "—"} mono />
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div>
              <h3 className="text-sm font-semibold text-[#F5F5F5]">Sanitized payload</h3>
              <p className="mt-1 text-[11px] text-[#747474]">
                Complete redacted details captured for this event
              </p>
            </div>
            <FileJson className="h-4 w-4 text-[#22E06A]" />
          </CardHeader>
          <CardContent>
            <pre className="max-h-[420px] overflow-auto rounded-md border border-[#2A2A2A] bg-[#050505] p-4 font-mono text-[11px] leading-5 text-[#A0A0A0]">
              {JSON.stringify(log.details_json || {}, null, 2)}
            </pre>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

function DetailField({
  icon: Icon,
  label,
  value,
  mono = false,
}: {
  icon: typeof Fingerprint;
  label: string;
  value: string;
  mono?: boolean;
}) {
  return (
    <div className="rounded-md border border-[#2A2A2A] bg-[#0A0A0A] p-3">
      <div className="flex items-center gap-2 text-[#747474]">
        <Icon className="h-3.5 w-3.5" />
        <span className="text-[10px] font-medium uppercase tracking-wider">{label}</span>
      </div>
      <p className={`mt-2 break-all text-xs text-[#F5F5F5] ${mono ? "font-mono" : ""}`}>
        {value}
      </p>
    </div>
  );
}

function DetailRow({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-[#2A2A2A]/70 pb-3 last:border-0">
      <span className="text-[11px] text-[#747474]">{label}</span>
      <span className={`break-all text-right text-xs text-[#F5F5F5] ${mono ? "font-mono" : ""}`}>
        {value}
      </span>
    </div>
  );
}
