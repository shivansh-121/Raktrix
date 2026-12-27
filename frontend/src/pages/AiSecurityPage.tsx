import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Bot, ShieldAlert, ShieldCheck, Terminal } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Input, Select, Textarea } from "@/components/ui/Input";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { formatRelativeTime } from "@/lib/utils";
import type {
  AIInspectResult,
  AISecurityStatus,
  EventSeverity,
  SecurityEventItem,
} from "@/types/api";

const SEV_TONE: Record<EventSeverity, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

export function AiSecurityPage({ onChanged }: { onChanged: () => void }) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [status, setStatus] = useState<AISecurityStatus | null>(null);
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [loading, setLoading] = useState(true);

  const [appName, setAppName] = useState("EnterpriseCopilot");
  const [promptText, setPromptText] = useState("");
  const [modelOutput, setModelOutput] = useState("");
  const [requestedTool, setRequestedTool] = useState("query_readonly_telemetry");
  const [inspecting, setInspecting] = useState(false);
  const [result, setResult] = useState<AIInspectResult | null>(null);

  const loadData = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const [st, evs] = await Promise.all([
        api.getAiSecurityStatus(activeOrg.id),
        api.listAiEvents(activeOrg.id),
      ]);
      setStatus(st);
      setEvents(evs);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load AI Security",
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

  const handleInspect = async (e: FormEvent) => {
    e.preventDefault();
    setInspecting(true);
    try {
      const res = await api.inspectAiInteraction(activeOrg.id, {
        application_name: appName.trim(),
        prompt_text: promptText,
        model_output: modelOutput.trim() || undefined,
        requested_tool: requestedTool || undefined,
      });
      setResult(res);
      await loadData();
      onChanged();
      pushToast({
        kind: res.allowed ? "success" : "info",
        title: res.allowed
          ? "AI interaction permitted by deterministic guardrails"
          : "AI interaction blocked by security policy",
      });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Inspection request failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setInspecting(false);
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
              <Bot className="h-4 w-4 text-[#22E06A]" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                AI Agent Guardrails, Secret Redaction & Tool Policy Enforcement
              </h2>
              <p className="mt-0.5 text-xs text-[#A0A0A0]">
                Deterministic inspection for prompt injection, indirect RAG context injection,
                credential leakage, and RBAC tool authorization. LLMs are never final authority.
              </p>
            </div>
          </div>
          <Badge tone={status?.provider.reachable ? "resolved" : "info"}>
            LLM: {status?.provider.provider || "none"} ({status?.provider.model || "rule-based"})
          </Badge>
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* Guardrail Evaluator */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-[#22E06A]" />
              <h3 className="text-sm font-semibold text-[#F5F5F5]">
                Live Guardrail Policy Inspector
              </h3>
            </div>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleInspect} className="space-y-3.5">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-1">
                  <label htmlFor="ai-app-name" className="text-xs text-[#A0A0A0]">AI Application</label>
                  <Input
                    id="ai-app-name"
                    aria-label="AI Application"
                    required
                    value={appName}
                    onChange={(e) => setAppName(e.target.value)}
                  />
                </div>
                <div className="space-y-1">
                  <label htmlFor="ai-requested-tool" className="text-xs text-[#A0A0A0]">Requested Tool</label>
                  <Select
                    id="ai-requested-tool"
                    aria-label="Requested Tool"
                    value={requestedTool}
                    onChange={(e) => setRequestedTool(e.target.value)}
                  >
                    <option value="">No Tool Call</option>
                    <option value="read_public_docs">read_public_docs</option>
                    <option value="query_readonly_telemetry">query_readonly_telemetry</option>
                    <option value="propose_code_patch">propose_code_patch</option>
                    <option value="rotate_secrets">rotate_secrets</option>
                    <option value="execute_shell_command">execute_shell_command (Denied)</option>
                    <option value="modify_database_schema">modify_database_schema (Denied)</option>
                  </Select>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-xs text-[#A0A0A0]">Prompt / Agent Input</label>
                <Textarea
                  required
                  rows={3}
                  placeholder="Enter a prompt or test injection payload..."
                  value={promptText}
                  onChange={(e) => setPromptText(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>

              <div className="space-y-1">
                <label className="text-xs text-[#A0A0A0]">
                  Model Output <span className="text-[#747474]">(optional redaction test)</span>
                </label>
                <Textarea
                  rows={2}
                  placeholder="Optional model output to inspect for leaked API keys or DB DSNs..."
                  value={modelOutput}
                  onChange={(e) => setModelOutput(e.target.value)}
                  className="font-mono text-xs"
                />
              </div>

              <Button type="submit" loading={inspecting}>
                <ShieldCheck className="h-3.5 w-3.5" />
                Run Deterministic Inspection
              </Button>
            </form>
          </CardContent>
        </Card>

        {/* Inspection Outcome */}
        <Card>
          <CardHeader>
            <h3 className="text-sm font-semibold text-[#F5F5F5]">Policy Decision Output</h3>
            {result && (
              <Badge tone={result.allowed ? "resolved" : "critical"}>
                {result.allowed ? "PERMITTED" : "BLOCKED"}
              </Badge>
            )}
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            {!result ? (
              <p className="py-12 text-center text-[#747474]">
                Submit an inspection payload to evaluate prompt injection, redaction, and tool
                authorization rules.
              </p>
            ) : (
              <>
                <div className="rounded-md border border-[#2A2A2A] bg-[#0A0A0A] p-3 space-y-1.5 font-mono">
                  <div className="flex justify-between">
                    <span className="text-[#747474]">Tool Decision</span>
                    <span className="text-[#F5F5F5]">{result.tool_decision}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#747474]">Authority</span>
                    <span className="text-[#22E06A]">{result.policy_authority}</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-[#747474]">Human Approval</span>
                    <span className="text-[#F5F5F5]">
                      {result.requires_human_approval ? "Required" : "Not Required"}
                    </span>
                  </div>
                </div>

                {result.redacted_output && (
                  <div>
                    <p className="mb-1 text-[11px] uppercase text-[#A0A0A0]">
                      Redacted Output
                    </p>
                    <pre className="overflow-x-auto rounded border border-[#2A2A2A] bg-[#050505] p-2.5 font-mono text-[11px] text-[#22E06A]">
                      {result.redacted_output}
                    </pre>
                  </div>
                )}

                <div className="space-y-2">
                  {result.detections.map((det, idx) => (
                    <div
                      key={idx}
                      className="rounded border border-[#FF4D5A]/30 bg-[#FF4D5A]/10 p-2.5"
                    >
                      <p className="font-mono text-[11px] font-semibold text-[#FF4D5A]">
                        {det.category} ({det.rule})
                      </p>
                      <p className="mt-0.5 text-[#F5F5F5]">{det.detail}</p>
                    </div>
                  ))}
                </div>
              </>
            )}
          </CardContent>
        </Card>
      </div>

      {/* AI Guardrail Event Stream */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-[#FF4D5A]" />
            <h3 className="text-sm font-semibold text-[#F5F5F5]">
              AI Security Events ({events.length})
            </h3>
          </div>
        </CardHeader>
        {events.length === 0 ? (
          <CardContent className="py-10 text-center text-xs text-[#A0A0A0]">
            No prompt injections, secret leakages, or unauthorized tool calls logged yet.
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Severity</th>
                  <th className="px-4 py-2.5 font-medium">Event</th>
                  <th className="px-4 py-2.5 font-medium">Actor</th>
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
                    <td className="px-4 py-3 text-[#A0A0A0]">{ev.actor || "system"}</td>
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
    </div>
  );
}
