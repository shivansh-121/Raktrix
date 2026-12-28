import { useCallback, useEffect, useRef, useState } from "react";
import { Search, ShieldCheck } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { Drawer } from "@/components/ui/Drawer";
import { Input, Select } from "@/components/ui/Input";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { formatUtcDate } from "@/lib/utils";
import type {
  VulnerabilityAnalysis,
  VulnerabilityCategory,
  VulnerabilityItem,
  VulnerabilitySeverity,
  VulnerabilityStatus,
} from "@/types/api";

const SEV_TONE: Record<VulnerabilitySeverity, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

export function VulnerabilitiesPage({ onChanged }: { onChanged: () => void }) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [severity, setSeverity] = useState<VulnerabilitySeverity | "">("");
  const [category, setCategory] = useState<VulnerabilityCategory | "">("");
  const [statusFilter, setStatusFilter] = useState<VulnerabilityStatus | "">("");

  const [selected, setSelected] = useState<VulnerabilityItem | null>(null);
  const [analysis, setAnalysis] = useState<VulnerabilityAnalysis | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const analysisRequestRef = useRef(0);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  const loadVulns = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const rows = await api.listVulnerabilities(activeOrg.id, {
        severity,
        category,
        status: statusFilter,
        search: debouncedSearch,
      });
      setItems(rows);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load vulnerabilities",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg, severity, category, statusFilter, debouncedSearch, pushToast]);

  useEffect(() => {
    void loadVulns();
  }, [loadVulns]);

  if (!activeOrg) return null;

  const canModify = activeOrg.role !== "viewer";

  const handleOpenDetail = async (vuln: VulnerabilityItem) => {
    const requestId = ++analysisRequestRef.current;
    setSelected(vuln);
    setAnalysis(null);
    setAnalyzing(true);
    try {
      const res = await api.analyzeVulnerability(activeOrg.id, vuln.id);
      if (analysisRequestRef.current === requestId) {
        setAnalysis(res);
      }
    } catch {
      if (analysisRequestRef.current === requestId) {
        setAnalysis(null);
      }
    } finally {
      if (analysisRequestRef.current === requestId) {
        setAnalyzing(false);
      }
    }
  };

  const handleStatusChange = async (newStatus: VulnerabilityStatus) => {
    if (!selected) return;
    try {
      const updated = await api.updateVulnerabilityStatus(activeOrg.id, selected.id, newStatus);
      setSelected(updated);
      setItems((prev) => prev.map((v) => (v.id === updated.id ? updated : v)));
      onChanged();
      pushToast({ kind: "success", title: `Marked vulnerability as ${newStatus}` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Status update failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="flex flex-col gap-3 p-4 lg:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#747474]" />
            <Input
              placeholder="Search title, file path, rule ID, or CVE..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-9"
            />
          </div>
          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3 lg:w-[540px]">
            <Select
              aria-label="Filter by severity"
              value={severity}
              onChange={(e) => setSeverity(e.target.value as VulnerabilitySeverity | "")}
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </Select>
            <Select
              aria-label="Filter by category"
              value={category}
              onChange={(e) => setCategory(e.target.value as VulnerabilityCategory | "")}
            >
              <option value="">All Categories</option>
              <option value="secret_exposure">Secret Exposure</option>
              <option value="sast">SAST Code Risk</option>
              <option value="dependency_cve">Dependency CVE</option>
              <option value="iac_misconfiguration">IaC Misconfig</option>
            </Select>
            <Select
              aria-label="Filter by status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as VulnerabilityStatus | "")}
            >
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="in_review">In Review</option>
              <option value="resolved">Resolved</option>
              <option value="ignored">Ignored</option>
            </Select>
          </div>
        </CardContent>
      </Card>

      <Card>
        {loading ? (
          <div className="space-y-2 p-4">
            <Skeleton className="h-12" />
            <Skeleton className="h-12" />
          </div>
        ) : items.length === 0 ? (
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <ShieldCheck className="mb-3 h-7 w-7 text-[#22E06A]" />
            <p className="text-sm font-medium text-[#F5F5F5]">
              No verified vulnerabilities recorded
            </p>
            <p className="mt-1 text-xs text-[#A0A0A0]">
              Run a repository scan in GitHub Security to detect secrets, SAST findings, or
              vulnerable packages.
            </p>
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Finding</th>
                  <th className="px-4 py-3 font-medium">Location</th>
                  <th className="px-4 py-3 font-medium">Scanner</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {items.map((item) => (
                  <tr
                    key={item.id}
                    onClick={() => void handleOpenDetail(item)}
                    className="cursor-pointer transition hover:bg-[#191919]/50"
                  >
                    <td className="px-4 py-3">
                      <Badge tone={SEV_TONE[item.severity]}>
                        {item.severity.toUpperCase()}
                      </Badge>
                    </td>
                    <td className="px-4 py-3">
                      <p className="font-medium text-[#F5F5F5]">{item.title}</p>
                      <p className="mt-0.5 font-mono text-[11px] text-[#747474]">
                        {item.rule_id || item.cve_id || item.category}
                      </p>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-[#A0A0A0]">
                      {item.file_path || "—"}
                      {item.line_number ? `:${item.line_number}` : ""}
                    </td>
                    <td className="px-4 py-3 font-mono uppercase text-[#22E06A]">
                      {item.scanner_source}
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={item.status === "resolved" ? "resolved" : "neutral"}>
                        {item.status}
                      </Badge>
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
        onClose={() => {
          analysisRequestRef.current += 1;
          setSelected(null);
          setAnalysis(null);
          setAnalyzing(false);
        }}
        title={selected?.title || "Vulnerability Details"}
        subtitle={selected?.id}
      >
        {selected && (
          <div className="space-y-5 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone={SEV_TONE[selected.severity]}>
                {selected.severity.toUpperCase()}
              </Badge>
              <Badge tone="info">{selected.scanner_source.toUpperCase()}</Badge>
              <Badge tone={selected.status === "resolved" ? "resolved" : "neutral"}>
                {selected.status}
              </Badge>
            </div>

            <div className="rounded-md border border-[#2A2A2A] bg-[#111111] p-4 space-y-2">
              <p className="text-[#F5F5F5]">{selected.description}</p>
              <div className="flex justify-between pt-2 text-[#747474]">
                <span>Location</span>
                <span className="font-mono text-[#22E06A]">
                  {selected.file_path || "—"}
                  {selected.line_number ? `:${selected.line_number}` : ""}
                </span>
              </div>
              <div className="flex justify-between text-[#747474]">
                <span>First Detected</span>
                <span className="font-mono">{formatUtcDate(selected.first_detected_at)}</span>
              </div>
            </div>

            {selected.code_snippet_redacted && (
              <div>
                <h3 className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-[#A0A0A0]">
                  Redacted Code Context
                </h3>
                <pre className="overflow-x-auto rounded-md border border-[#2A2A2A] bg-[#050505] p-3 font-mono text-[11px] text-[#F5F5F5]">
                  {selected.code_snippet_redacted}
                </pre>
              </div>
            )}

            <div className="rounded-md border border-[#2A2A2A] bg-[#111111] p-4 space-y-2">
              <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[#22E06A]">
                Security Analysis & Remediation Guidance
              </h3>
              {analyzing ? (
                <Skeleton className="h-16" />
              ) : analysis ? (
                <div className="space-y-2 text-[#A0A0A0]">
                  <p>{analysis.potential_impact}</p>
                  <p className="text-[#F5F5F5]">{analysis.secure_pattern_recommendation}</p>
                  <p className="font-mono text-[10px] text-[#747474]">
                    Classification: {analysis.detection_classification} • Developer review
                    required before patching
                  </p>
                </div>
              ) : (
                <p className="text-[#A0A0A0]">{selected.remediation_guidance}</p>
              )}
            </div>

            {canModify && (
              <div className="flex flex-wrap gap-2 pt-2">
                {(["open", "in_review", "resolved", "ignored"] as VulnerabilityStatus[]).map(
                  (st) => (
                    <Button
                      key={st}
                      size="sm"
                      variant={selected.status === st ? "primary" : "secondary"}
                      onClick={() => void handleStatusChange(st)}
                    >
                      Mark {st.replace("_", " ")}
                    </Button>
                  )
                )}
              </div>
            )}
          </div>
        )}
      </Drawer>
    </div>
  );
}
