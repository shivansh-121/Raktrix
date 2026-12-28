import { useCallback, useEffect, useState } from "react";
import { Download, FileBarChart2, RefreshCw } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { formatUtcDate } from "@/lib/utils";
import type { SecurityReportSummary } from "@/types/api";

export function SecurityReportsPage() {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [report, setReport] = useState<SecurityReportSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadReport = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    setError(null);
    try {
      const data = await api.getSecurityReport(activeOrg.id);
      setReport(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to generate report");
      pushToast({
        kind: "error",
        title: "Failed to generate report",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg, pushToast]);

  useEffect(() => {
    void loadReport();
  }, [loadReport]);

  if (!activeOrg) return null;

  const triggerDownload = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadJson = () => {
    if (!report) return;
    triggerDownload(
      `raktrix-report-${activeOrg.slug}.json`,
      JSON.stringify(report, null, 2),
      "application/json"
    );
  };

  const handleDownloadMarkdown = async () => {
    try {
      const md = await api.downloadMarkdownReport(activeOrg.id);
      triggerDownload(`raktrix-report-${activeOrg.slug}.md`, md, "text/markdown");
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Markdown export failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  if (loading) {
    return <Skeleton className="h-72" />;
  }

  if (!report) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center py-12 text-center">
          <FileBarChart2 className="mb-3 h-7 w-7 text-[#FF4D5A]" />
          <h2 className="text-sm font-semibold text-[#F5F5F5]">Report unavailable</h2>
          <p className="mt-1 max-w-md text-xs text-[#A0A0A0]">
            {error || "Unable to generate a security report for this workspace."}
          </p>
          <Button size="sm" className="mt-4" onClick={() => void loadReport()}>
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-6">
      <Card>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#22E06A]/40 bg-[#191919]">
              <FileBarChart2 className="h-4 w-4 text-[#22E06A]" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                Security Posture & Compliance Reports
              </h2>
              <p className="mt-0.5 font-mono text-[11px] text-[#747474]">
                Generated strictly from persistent database records • {formatUtcDate(report.generated_at)}
              </p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <Button size="sm" variant="secondary" onClick={() => void loadReport()}>
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </Button>
            <Button size="sm" variant="secondary" onClick={handleDownloadJson}>
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </Button>
            <Button size="sm" onClick={() => void handleDownloadMarkdown()}>
              <Download className="h-3.5 w-3.5" />
              Export Markdown
            </Button>
          </div>
        </CardContent>
      </Card>

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card elevated className="p-4">
          <p className="text-[11px] uppercase text-[#747474]">Monitored Assets</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-[#F5F5F5]">
            {report.total_assets}
          </p>
        </Card>
        <Card elevated className="p-4">
          <p className="text-[11px] uppercase text-[#747474]">Open Vulnerabilities</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-[#F5F5F5]">
            {report.open_vulnerabilities_total}
          </p>
        </Card>
        <Card elevated className="p-4">
          <p className="text-[11px] uppercase text-[#747474]">Active / Resolved Incidents</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-[#F5F5F5]">
            {report.active_incidents} / {report.resolved_incidents}
          </p>
        </Card>
        <Card elevated className="p-4">
          <p className="text-[11px] uppercase text-[#747474]">Audit Trail Records</p>
          <p className="mt-1 font-mono text-2xl font-semibold text-[#F5F5F5]">
            {report.audit_events_total}
          </p>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <h3 className="text-sm font-semibold text-[#F5F5F5]">
            Policy Compliance Snapshot
          </h3>
        </CardHeader>
        <CardContent className="space-y-2.5">
          {report.policy_evaluations.length === 0 ? (
            <p className="text-xs text-[#747474]">
              No active security policies configured for this organization.
            </p>
          ) : (
            report.policy_evaluations.map((pol) => (
              <div
                key={pol.policy_id}
                className="flex flex-col gap-1 rounded-md border border-[#2A2A2A] bg-[#0A0A0A] p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div>
                  <p className="text-xs font-medium text-[#F5F5F5]">{pol.name}</p>
                  <p className="text-[11px] text-[#A0A0A0]">{pol.reason}</p>
                </div>
                <Badge tone={pol.status === "compliant" ? "resolved" : "critical"}>
                  {pol.status.toUpperCase()}
                </Badge>
              </div>
            ))
          )}
        </CardContent>
      </Card>
    </div>
  );
}
