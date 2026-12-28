import { useCallback, useEffect, useState } from "react";
import { ScrollText, Search, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { Input, Select } from "@/components/ui/Input";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { ApiError, api } from "@/lib/api";
import { canViewAuditLogs, formatUtcDate } from "@/lib/utils";
import type { AuditLog, AuditStatus } from "@/types/api";

const PAGE_SIZE = 20;

interface AuditLogsPageProps {
  onOpenDetail: (logId: string) => void;
}

export function AuditLogsPage({ onOpenDetail }: AuditLogsPageProps) {
  const { activeOrg } = useAuth();
  const [logs, setLogs] = useState<AuditLog[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<AuditStatus | "">("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  const loadLogs = useCallback(async () => {
    if (!activeOrg || !canViewAuditLogs(activeOrg.role)) {
      setLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.listAuditLogs(activeOrg.id, {
        status: statusFilter,
        search: debouncedSearch,
        limit: PAGE_SIZE,
        offset,
      });
      setLogs(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load audit logs");
    } finally {
      setLoading(false);
    }
  }, [activeOrg, statusFilter, debouncedSearch, offset]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  if (!activeOrg) return null;

  if (!canViewAuditLogs(activeOrg.role)) {
    return (
      <Card>
        <CardContent className="flex flex-col items-center justify-center py-12 text-center">
          <ShieldAlert className="mb-3 h-7 w-7 text-[#FF4D5A]" />
          <h2 className="text-sm font-semibold text-[#F5F5F5]">
            Restricted Audit Log Access
          </h2>
          <p className="mt-1 max-w-md text-xs text-[#A0A0A0]">
            Tenant audit logs are restricted to <span className="font-mono">owner</span>,{" "}
            <span className="font-mono">admin</span>, and{" "}
            <span className="font-mono">security_analyst</span> roles.
          </p>
        </CardContent>
      </Card>
    );
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="flex flex-col gap-3 p-4 sm:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#747474]" />
            <Input
              placeholder="Search action, actor email, or resource UUID..."
              value={search}
              onChange={(e) => {
                setOffset(0);
                setSearch(e.target.value);
              }}
              className="pl-9"
            />
          </div>
          <Select
            aria-label="Filter by audit outcome"
            value={statusFilter}
            onChange={(e) => {
              setOffset(0);
              setStatusFilter(e.target.value as AuditStatus | "");
            }}
            className="sm:w-48"
          >
            <option value="">All Outcomes</option>
            <option value="success">Success</option>
            <option value="denied">Denied</option>
            <option value="failure">Failure</option>
          </Select>
        </CardContent>
      </Card>

      <Card>
        {loading ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 5 }).map((_, i) => (
              <Skeleton key={i} className="h-10" />
            ))}
          </div>
        ) : error ? (
          <CardContent className="py-10 text-center text-sm text-[#FF4D5A]">{error}</CardContent>
        ) : logs.length === 0 ? (
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <ScrollText className="mb-3 h-7 w-7 text-[#747474]" />
            <p className="text-sm font-medium text-[#F5F5F5]">No matching audit records</p>
          </CardContent>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                  <tr>
                    <th className="px-4 py-3 font-medium">Timestamp (UTC)</th>
                    <th className="px-4 py-3 font-medium">Action</th>
                    <th className="px-4 py-3 font-medium">Actor</th>
                    <th className="px-4 py-3 font-medium">Resource</th>
                    <th className="px-4 py-3 font-medium">Status</th>
                    <th className="px-4 py-3 font-medium">Criticality</th>
                    <th className="px-4 py-3 font-medium">Source IP</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A2A2A]/70">
                  {logs.map((entry) => (
                    <tr
                      key={entry.id}
                      onClick={() => onOpenDetail(entry.id)}
                      className="cursor-pointer transition hover:bg-[#191919]/50"
                    >
                      <td className="px-4 py-2.5 font-mono text-[11px] text-[#A0A0A0]">
                        {formatUtcDate(entry.created_at)}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[#F5F5F5]">
                        {entry.action}
                      </td>
                      <td className="px-4 py-2.5 text-[#A0A0A0]">
                        {entry.actor_email || "system"}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-[#A0A0A0]">
                        {entry.resource_type}
                        {entry.resource_id ? `:${entry.resource_id.slice(0, 8)}…` : ""}
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge
                          tone={
                            entry.status === "success"
                              ? "resolved"
                              : entry.status === "denied"
                                ? "critical"
                                : "high"
                          }
                        >
                          {entry.status}
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge
                          tone={
                            entry.severity === "critical"
                              ? "critical"
                              : entry.severity === "high"
                                ? "high"
                                : entry.severity === "medium"
                                  ? "medium"
                                  : "low"
                          }
                        >
                          {entry.severity}
                        </Badge>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px] text-[#747474]">
                        {entry.ip_address || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="flex items-center justify-between border-t border-[#2A2A2A] px-4 py-3 text-xs text-[#A0A0A0]">
              <span className="font-mono">
                Showing {offset + 1}–{Math.min(offset + logs.length, total)} of {total}
              </span>
              <div className="flex gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={offset === 0}
                  onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
                >
                  Previous
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={offset + PAGE_SIZE >= total}
                  onClick={() => setOffset((o) => o + PAGE_SIZE)}
                >
                  Next
                </Button>
              </div>
            </div>
          </>
        )}
      </Card>

    </div>
  );
}
