import { useCallback, useEffect, useState } from "react";
import { BrainCircuit, RefreshCw, ShieldAlert } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Drawer } from "@/components/ui/Drawer";
import { Input, Select, Textarea } from "@/components/ui/Input";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { formatUtcDate } from "@/lib/utils";
import type { IncidentItem, IncidentSeverity, IncidentStatus } from "@/types/api";

const SEV_TONE: Record<IncidentSeverity, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

export function ThreatCenterPage({ onChanged }: { onChanged: () => void }) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [correlating, setCorrelating] = useState(false);

  const [selected, setSelected] = useState<IncidentItem | null>(null);
  const [investigating, setInvestigating] = useState(false);
  const [analystEmail, setAnalystEmail] = useState("");
  const [notes, setNotes] = useState("");
  const [statusEdit, setStatusEdit] = useState<IncidentStatus>("active");

  const loadIncidents = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const list = await api.listIncidents(activeOrg.id);
      setIncidents(list);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load incidents",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg, pushToast]);

  useEffect(() => {
    void loadIncidents();
  }, [loadIncidents]);

  if (!activeOrg) return null;

  const canTriage =
    activeOrg.role === "owner" ||
    activeOrg.role === "admin" ||
    activeOrg.role === "security_analyst";
  const canInvestigate = activeOrg.role !== "viewer";

  const handleCorrelate = async () => {
    setCorrelating(true);
    try {
      const result = await api.correlateIncidents(activeOrg.id);
      await loadIncidents();
      onChanged();
      pushToast({
        kind: "info",
        title: `Correlation complete (${result.length} active incident cluster(s))`,
      });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Correlation failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setCorrelating(false);
    }
  };

  const openIncident = (item: IncidentItem) => {
    setSelected(item);
    setAnalystEmail(item.assigned_analyst_email || "");
    setNotes(item.investigation_notes || "");
    setStatusEdit(item.status);
  };

  const handleInvestigate = async () => {
    if (!selected) return;
    setInvestigating(true);
    try {
      const updated = await api.investigateIncident(activeOrg.id, selected.id);
      setSelected(updated);
      setIncidents((prev) => prev.map((i) => (i.id === updated.id ? updated : i)));
      pushToast({ kind: "success", title: "Structured threat investigation updated" });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Investigation failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setInvestigating(false);
    }
  };

  const handleSaveTriage = async () => {
    if (!selected) return;
    try {
      const updated = await api.updateIncident(activeOrg.id, selected.id, {
        status: statusEdit,
        assigned_analyst_email: analystEmail.trim(),
        investigation_notes: notes,
      });
      setSelected(updated);
      setIncidents((prev) => prev.map((i) => (i.id === updated.id ? updated : i)));
      onChanged();
      pushToast({ kind: "success", title: "Incident triage saved" });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to save triage",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  if (loading) {
    return <Skeleton className="h-72" />;
  }

  return (
    <div className="space-y-6">
      <Card>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#FF4D5A]/40 bg-[#191919]">
              <ShieldAlert className="h-4 w-4 text-[#FF4D5A]" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                Threat Center & Cross-Signal Incident Correlation
              </h2>
              <p className="mt-0.5 text-xs text-[#A0A0A0]">
                Correlates confirmed scanner vulnerabilities with database, API, and AI runtime
                signals. AI hypotheses are explicitly separated from verified evidence.
              </p>
            </div>
          </div>
          {activeOrg.role !== "viewer" && (
            <Button size="sm" loading={correlating} onClick={() => void handleCorrelate()}>
              <RefreshCw className="h-3.5 w-3.5" />
              Run Threat Correlation
            </Button>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <h3 className="text-sm font-semibold text-[#F5F5F5]">
            Incidents ({incidents.length})
          </h3>
        </CardHeader>
        {incidents.length === 0 ? (
          <CardContent className="py-12 text-center text-xs text-[#A0A0A0]">
            No correlated security incidents active. Run Threat Correlation once scanner
            findings or runtime telemetry exist.
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Incident</th>
                  <th className="px-4 py-3 font-medium">Source</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Analyst</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {incidents.map((inc) => (
                  <tr
                    key={inc.id}
                    onClick={() => openIncident(inc)}
                    className="cursor-pointer transition hover:bg-[#191919]/50"
                  >
                    <td className="px-4 py-3">
                      <Badge tone={SEV_TONE[inc.severity]}>{inc.severity.toUpperCase()}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-medium text-[#F5F5F5]">{inc.title}</p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#747474]">
                        {inc.evidence_refs_json.length} evidence ref(s) • {inc.category}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono text-[#22E06A]">
                      {inc.detection_source}
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={inc.status === "resolved" ? "resolved" : "high"}>
                        {inc.status}
                      </Badge>
                    </td>
                    <td className="px-4 py-3 text-[#A0A0A0]">
                      {inc.assigned_analyst_email || "Unassigned"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Drawer
        open={Boolean(selected)}
        onClose={() => setSelected(null)}
        title={selected?.title || "Incident Investigation"}
        subtitle={selected?.id}
      >
        {selected && (
          <div className="space-y-5 text-xs">
            <div className="rounded-md border border-[#2A2A2A] bg-[#111111] p-4 space-y-2">
              <p className="text-[#F5F5F5]">{selected.summary}</p>
              <div className="flex justify-between pt-2 text-[#747474]">
                <span>First Detected</span>
                <span className="font-mono">{formatUtcDate(selected.first_detected_at)}</span>
              </div>
              <div className="flex justify-between text-[#747474]">
                <span>Affected Assets</span>
                <span className="font-mono text-[#A0A0A0]">
                  {selected.affected_assets_json.join(", ") || "—"}
                </span>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#A0A0A0]">
                  AI-Assisted Structured Investigation
                </h3>
                {canInvestigate && (
                  <Button
                    size="sm"
                    variant="secondary"
                    loading={investigating}
                    onClick={() => void handleInvestigate()}
                  >
                    <BrainCircuit className="h-3.5 w-3.5" />
                    Run Investigation
                  </Button>
                )}
              </div>
              {selected.ai_investigation_json ? (
                <div className="rounded-md border border-[#2A2A2A] bg-[#0A0A0A] p-4 space-y-2.5">
                  <div className="flex items-center justify-between font-mono text-[11px]">
                    <span className="text-[#22E06A]">
                      Provider: {selected.ai_investigation_json.provider_used}
                    </span>
                    <span className="text-[#A0A0A0]">
                      Confidence: {Math.round(selected.ai_investigation_json.confidence * 100)}%
                    </span>
                  </div>
                  <p className="text-[#F5F5F5]">
                    <strong>Impact:</strong> {selected.ai_investigation_json.potential_impact}
                  </p>
                  <p className="text-[#22E06A]">
                    <strong>AI Hypothesis (Requires Evidence):</strong>{" "}
                    {selected.ai_investigation_json.classification_breakdown.ai_hypothesis}
                  </p>
                  <p className="text-[#A0A0A0]">
                    <strong>Recommended Action:</strong>{" "}
                    {selected.ai_investigation_json.recommended_action}
                  </p>
                  <div className="flex gap-2 pt-1 font-mono text-[10px]">
                    <Badge tone="resolved">
                      Confirmed Findings:{" "}
                      {selected.ai_investigation_json.classification_breakdown.confirmed_scanner_findings}
                    </Badge>
                    <Badge tone="info">
                      Rule Detections:{" "}
                      {selected.ai_investigation_json.classification_breakdown.rule_based_detections}
                    </Badge>
                  </div>
                </div>
              ) : (
                <p className="text-[#747474]">
                  {canInvestigate
                    ? 'Click "Run Investigation" to synthesize evidence and remediation steps.'
                    : "No structured investigation has been generated yet."}
                </p>
              )}
            </div>

            {canTriage && (
              <div className="space-y-3 border-t border-[#2A2A2A] pt-4">
                <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#A0A0A0]">
                  Analyst Triage
                </h3>
                <div className="grid gap-3 sm:grid-cols-2">
                  <Select
                    aria-label="Incident triage status"
                    value={statusEdit}
                    onChange={(e) => setStatusEdit(e.target.value as IncidentStatus)}
                  >
                    <option value="active">Active</option>
                    <option value="investigating">Investigating</option>
                    <option value="resolved">Resolved</option>
                    <option value="dismissed">Dismissed</option>
                  </Select>
                  <Input
                    placeholder="analyst@company.com"
                    value={analystEmail}
                    onChange={(e) => setAnalystEmail(e.target.value)}
                  />
                </div>
                <Textarea
                  rows={3}
                  placeholder="Investigation notes and containment verification..."
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
                <div className="flex justify-end">
                  <Button size="sm" onClick={() => void handleSaveTriage()}>
                    Save Triage
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
