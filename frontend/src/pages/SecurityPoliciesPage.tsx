import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Play, Plus, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Input, Select } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { canManageOrg } from "@/lib/utils";
import type {
  PolicyEnforcementMode,
  PolicyEvalResult,
  PolicyType,
  SecurityPolicyItem,
} from "@/types/api";

export function SecurityPoliciesPage({ onChanged }: { onChanged: () => void }) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [policies, setPolicies] = useState<SecurityPolicyItem[]>([]);
  const [evaluations, setEvaluations] = useState<PolicyEvalResult[]>([]);
  const [loading, setLoading] = useState(true);
  const [evaluating, setEvaluating] = useState(false);

  const [modalOpen, setModalOpen] = useState(false);
  const [name, setName] = useState("");
  const [policyType, setPolicyType] = useState<PolicyType>("pr_secret_block");
  const [enforcementMode, setEnforcementMode] = useState<PolicyEnforcementMode>("block");
  const [submitting, setSubmitting] = useState(false);

  const loadPolicies = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const list = await api.listPolicies(activeOrg.id);
      setPolicies(list);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load policies",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg, pushToast]);

  useEffect(() => {
    void loadPolicies();
  }, [loadPolicies]);

  if (!activeOrg) return null;

  const isAdmin = canManageOrg(activeOrg.role);

  const handleSeedDefaults = async () => {
    try {
      await api.seedDefaultPolicies(activeOrg.id);
      await loadPolicies();
      pushToast({ kind: "success", title: "Seeded baseline deterministic policies" });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Could not seed defaults",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  const handleEvaluate = async () => {
    setEvaluating(true);
    try {
      const res = await api.evaluatePolicies(activeOrg.id);
      setEvaluations(res.results);
      onChanged();
      pushToast({ kind: "info", title: `Evaluated ${res.evaluated_count} policy rule(s)` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Policy evaluation failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setEvaluating(false);
    }
  };

  const handleToggle = async (item: SecurityPolicyItem) => {
    try {
      const updated = await api.updatePolicy(activeOrg.id, item.id, {
        enabled: !item.enabled,
      });
      setPolicies((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Policy update failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await api.createPolicy(activeOrg.id, {
        name: name.trim(),
        policy_type: policyType,
        enabled: true,
        enforcement_mode: enforcementMode,
        config_json: {},
      });
      setName("");
      setModalOpen(false);
      await loadPolicies();
      pushToast({ kind: "success", title: "Created deterministic policy" });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to create policy",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setSubmitting(false);
    }
  };

  if (loading) {
    return <Skeleton className="h-64" />;
  }

  return (
    <div className="space-y-6">
      <Card>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-md border border-[#22E06A]/30 bg-[#191919]">
              <SlidersHorizontal className="h-4 w-4 text-[#22E06A]" />
            </div>
            <div>
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                Deterministic Security Policy Governance
              </h2>
              <p className="mt-0.5 text-xs text-[#A0A0A0]">
                Enforces deterministic PR secret blocks, vulnerability thresholds, and mandatory
                human-approval gates completely separated from LLM output.
              </p>
              <p className="mt-1 text-[11px] text-[#747474]">
                Rules are HMAC-sealed. Creating, editing, toggling, or deleting a policy
                requires email 2FA and a fresh MFA-verified session.
              </p>
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            {activeOrg.role !== "viewer" && activeOrg.role !== "developer" && (
              <Button size="sm" variant="secondary" loading={evaluating} onClick={() => void handleEvaluate()}>
                <Play className="h-3.5 w-3.5" />
                Evaluate Policies
              </Button>
            )}
            {isAdmin && policies.length === 0 && (
              <Button size="sm" variant="secondary" onClick={() => void handleSeedDefaults()}>
                Seed Recommended Defaults
              </Button>
            )}
            {isAdmin && (
              <Button size="sm" onClick={() => setModalOpen(true)}>
                <Plus className="h-3.5 w-3.5" />
                Add Policy
              </Button>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <h3 className="text-sm font-semibold text-[#F5F5F5]">
            Configured Rules ({policies.length})
          </h3>
        </CardHeader>
        {policies.length === 0 ? (
          <CardContent className="py-10 text-center text-xs text-[#A0A0A0]">
            No security policies configured yet. Seed recommended defaults or create a rule.
          </CardContent>
        ) : (
          <div className="divide-y divide-[#2A2A2A]/70">
            {policies.map((pol) => (
              <div
                key={pol.id}
                className="flex flex-col gap-2 px-5 py-3.5 sm:flex-row sm:items-center sm:justify-between"
              >
                <div>
                  <p className="text-xs font-semibold text-[#F5F5F5]">{pol.name}</p>
                  <p className="mt-0.5 font-mono text-[11px] text-[#747474]">
                    {pol.policy_type} • mode: {pol.enforcement_mode}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  {pol.integrity_verified === false && (
                    <Badge tone="critical">Integrity Failed</Badge>
                  )}
                  <Badge tone={pol.enabled ? "resolved" : "neutral"}>
                    {pol.enabled ? "Enabled" : "Disabled"}
                  </Badge>
                  {isAdmin && (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={pol.integrity_verified === false}
                      title={
                        pol.integrity_verified === false
                          ? "Tampered policies are locked; delete and recreate the rule"
                          : undefined
                      }
                      onClick={() => void handleToggle(pol)}
                    >
                      {pol.enabled ? "Disable" : "Enable"}
                    </Button>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </Card>

      {evaluations.length > 0 && (
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#22E06A]" />
              <h3 className="text-sm font-semibold text-[#F5F5F5]">
                Latest Policy Evaluation Results
              </h3>
            </div>
          </CardHeader>
          <CardContent className="space-y-2.5">
            {evaluations.map((ev) => (
              <div
                key={ev.policy_id}
                className="flex flex-col gap-1 rounded-md border border-[#2A2A2A] bg-[#0A0A0A] p-3 sm:flex-row sm:items-center sm:justify-between"
              >
                <div>
                  <p className="text-xs font-medium text-[#F5F5F5]">{ev.name}</p>
                  <p className="text-[11px] text-[#A0A0A0]">{ev.reason}</p>
                </div>
                <Badge tone={ev.status === "compliant" ? "resolved" : "critical"}>
                  {ev.status === "tampered" ? "TAMPERED — BLOCKED" : ev.status.toUpperCase()}
                </Badge>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title="Create Deterministic Policy"
        description="Configure enforceable tenant rules evaluated against verified findings."
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs text-[#A0A0A0]">Policy Name</label>
            <Input
              required
              placeholder="Alert on critical SAST findings"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Rule Type</label>
              <Select
                aria-label="Policy rule type"
                value={policyType}
                onChange={(e) => setPolicyType(e.target.value as PolicyType)}
              >
                <option value="pr_secret_block">Block PRs with Secrets</option>
                <option value="pr_require_checks">Require PR Security Checks</option>
                <option value="critical_vuln_alert">Alert on Critical Vulns</option>
                <option value="db_anomaly_alert">Alert on DB Anomalies</option>
                <option value="require_remediation_approval">Require Patch Approval</option>
                <option value="restrict_findings_access">Restrict Findings Access</option>
                <option value="alert_threshold">Alert on High/Critical Threshold</option>
              </Select>
            </div>
            <div className="space-y-1.5">
              <label className="text-xs text-[#A0A0A0]">Enforcement Mode</label>
              <Select
                aria-label="Policy enforcement mode"
                value={enforcementMode}
                onChange={(e) =>
                  setEnforcementMode(e.target.value as PolicyEnforcementMode)
                }
              >
                <option value="block">Block</option>
                <option value="alert">Alert</option>
                <option value="require_approval">Require Approval</option>
              </Select>
            </div>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setModalOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" loading={submitting}>
              Create Policy
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
