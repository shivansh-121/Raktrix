import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  FolderGit2,
  GitBranch,
  Play,
  Plus,
  ShieldCheck,
  Trash2,
  Webhook,
} from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import {
  canDeleteAssets,
  canManageOrg,
  canWriteAssets,
  formatRelativeTime,
} from "@/lib/utils";
import type {
  GitHubStatusResponse,
  RepositoryItem,
  ScanRunItem,
  WebhookDeliveryItem,
} from "@/types/api";

export function GitHubSecurityPage({ onScanCompleted }: { onScanCompleted: () => void }) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [statusInfo, setStatusInfo] = useState<GitHubStatusResponse | null>(null);
  const [repos, setRepos] = useState<RepositoryItem[]>([]);
  const [scans, setScans] = useState<ScanRunItem[]>([]);
  const [webhooks, setWebhooks] = useState<WebhookDeliveryItem[]>([]);
  const [loading, setLoading] = useState(true);

  const [connectOpen, setConnectOpen] = useState(false);
  const [fullName, setFullName] = useState("");
  const [defaultBranch, setDefaultBranch] = useState("main");
  const [localPath, setLocalPath] = useState("");
  const [submittingRepo, setSubmittingRepo] = useState(false);

  const [appLogin, setAppLogin] = useState("");
  const [installId, setInstallId] = useState("");
  const [savingApp, setSavingApp] = useState(false);
  const [scanningId, setScanningId] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const [ghStatus, repoList, scanList, hookList] = await Promise.all([
        api.getGitHubStatus(activeOrg.id),
        api.listRepositories(activeOrg.id),
        api.listScanRuns(activeOrg.id),
        api.listWebhookDeliveries(activeOrg.id),
      ]);
      setStatusInfo(ghStatus);
      setRepos(repoList);
      setScans(scanList);
      setWebhooks(hookList);
      setAppLogin(ghStatus.integration?.account_login || "");
      setInstallId(ghStatus.integration?.external_installation_id || "");
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load GitHub Security module",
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
  const canManage = canManageOrg(activeOrg.role);
  const canScan = activeOrg.role !== "viewer";

  const handleSaveGitHubApp = async (e: FormEvent) => {
    e.preventDefault();
    setSavingApp(true);
    try {
      await api.configureGitHubIntegration(activeOrg.id, {
        account_login: appLogin.trim(),
        external_installation_id: installId.trim() || undefined,
      });
      pushToast({ kind: "success", title: "GitHub App installation saved" });
      await loadAll();
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Could not save GitHub App settings",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setSavingApp(false);
    }
  };

  const handleConnectRepo = async (e: FormEvent) => {
    e.preventDefault();
    setSubmittingRepo(true);
    try {
      await api.connectRepository(activeOrg.id, {
        full_name: fullName.trim(),
        default_branch: defaultBranch.trim() || "main",
        local_path: localPath.trim() || undefined,
        is_private: true,
      });
      pushToast({ kind: "success", title: `Connected ${fullName.trim()}` });
      setFullName("");
      setLocalPath("");
      setConnectOpen(false);
      await loadAll();
      onScanCompleted();
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to connect repository",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setSubmittingRepo(false);
    }
  };

  const handleRunScan = async (repo: RepositoryItem) => {
    setScanningId(repo.id);
    try {
      const result = await api.triggerRepositoryScan(activeOrg.id, repo.id);
      pushToast({
        kind: result.findings_count > 0 ? "info" : "success",
        title: `Scan ${result.status} for ${repo.full_name}`,
        description: `${result.findings_count} normalized finding(s) recorded.`,
      });
      await loadAll();
      onScanCompleted();
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Repository scan failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setScanningId(null);
    }
  };

  const handleDisconnect = async (repo: RepositoryItem) => {
    try {
      await api.disconnectRepository(activeOrg.id, repo.id);
      pushToast({ kind: "info", title: `Disconnected ${repo.full_name}` });
      await loadAll();
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to disconnect repository",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-36" />
        <Skeleton className="h-64" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* GitHub App & Local Scanner Status */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#22E06A]" />
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                GitHub App Installation (Least-Privilege)
              </h2>
            </div>
            <Badge
              tone={statusInfo?.github_app_configured ? "resolved" : "neutral"}
            >
              {statusInfo?.github_app_configured
                ? "App Credentials Configured"
                : "Awaiting App Key Env"}
            </Badge>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-xs text-[#A0A0A0]">
              Raktrix authenticates via GitHub App installations and never asks for personal
              access tokens in the browser. Webhook endpoint:{" "}
              <span className="font-mono text-[#22E06A]">/api/v1/github/webhooks</span>
            </p>
            <form onSubmit={handleSaveGitHubApp} className="grid gap-3 sm:grid-cols-3">
              <Input
                required
                placeholder="GitHub org/user login"
                value={appLogin}
                onChange={(e) => setAppLogin(e.target.value)}
                disabled={!canManage}
              />
              <Input
                placeholder="Installation ID (optional)"
                value={installId}
                onChange={(e) => setInstallId(e.target.value)}
                disabled={!canManage}
                className="font-mono"
              />
              <Button type="submit" size="md" loading={savingApp} disabled={!canManage}>
                Save Installation
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <h2 className="text-sm font-semibold text-[#F5F5F5]">
              Control Plane Scanner Binaries
            </h2>
          </CardHeader>
          <CardContent className="space-y-2.5 text-xs">
            {statusInfo &&
              Object.entries(statusInfo.scanners).map(([name, info]) => (
                <div
                  key={name}
                  className="flex items-center justify-between rounded-md border border-[#2A2A2A] bg-[#0A0A0A] px-3 py-2"
                >
                  <span className="font-mono uppercase text-[#F5F5F5]">{name}</span>
                  <Badge tone={info.available ? "resolved" : "neutral"}>
                    {info.available ? "Ready" : "Not Installed"}
                  </Badge>
                </div>
              ))}
            <div className="flex items-center justify-between rounded-md border border-[#2A2A2A] bg-[#0A0A0A] px-3 py-2">
              <span className="font-mono text-[#A0A0A0]">HMAC Webhook Secret</span>
              <Badge tone={statusInfo?.webhook_secret_configured ? "resolved" : "neutral"}>
                {statusInfo?.webhook_secret_configured ? "Configured" : "Not Set"}
              </Badge>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Connected Repositories */}
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <FolderGit2 className="h-4 w-4 text-[#22E06A]" />
            <h2 className="text-sm font-semibold text-[#F5F5F5]">
              Connected Repositories ({repos.length})
            </h2>
          </div>
          {canWrite && (
            <Button size="sm" onClick={() => setConnectOpen(true)}>
              <Plus className="h-3.5 w-3.5" />
              Connect Repository
            </Button>
          )}
        </CardHeader>
        {repos.length === 0 ? (
          <CardContent className="py-10 text-center text-xs text-[#A0A0A0]">
            No repositories connected yet. Connect a repository (with an optional local checkout
            path for immediate Semgrep/Gitleaks/Trivy execution).
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Repository</th>
                  <th className="px-4 py-2.5 font-medium">Branch</th>
                  <th className="px-4 py-2.5 font-medium">Checkout Path</th>
                  <th className="px-4 py-2.5 font-medium">Last Scan</th>
                  <th className="px-4 py-2.5 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {repos.map((repo) => (
                  <tr key={repo.id} className="hover:bg-[#191919]/40">
                    <td className="px-4 py-3 font-mono font-medium text-[#F5F5F5]">
                      {repo.full_name}
                    </td>
                    <td className="px-4 py-3">
                      <span className="inline-flex items-center gap-1 font-mono text-[#A0A0A0]">
                        <GitBranch className="h-3 w-3" />
                        {repo.default_branch}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-[11px] text-[#747474]">
                      {repo.local_path || "Awaiting agent / checkout"}
                    </td>
                    <td className="px-4 py-3">
                      {repo.last_scan_status ? (
                        <Badge
                          tone={
                            repo.last_scan_status === "completed" ? "resolved" : "info"
                          }
                        >
                          {repo.last_scan_status} ({formatRelativeTime(repo.last_scanned_at)})
                        </Badge>
                      ) : (
                        <span className="text-[#747474]">Never scanned</span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {canScan && (
                          <Button
                            size="sm"
                            variant="secondary"
                            loading={scanningId === repo.id}
                            onClick={() => void handleRunScan(repo)}
                          >
                            <Play className="h-3 w-3" />
                            Scan Now
                          </Button>
                        )}
                        {canDelete && (
                          <button
                            type="button"
                            onClick={() => void handleDisconnect(repo)}
                            className="rounded p-1.5 text-[#747474] hover:bg-[#FF4D5A]/15 hover:text-[#FF4D5A] cursor-pointer"
                            aria-label={`Disconnect ${repo.full_name}`}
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

      {/* Scan Runs & Webhook Deliveries */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <h3 className="text-sm font-semibold text-[#F5F5F5]">
              Recent Scan Runs ({scans.length})
            </h3>
          </CardHeader>
          <div className="overflow-x-auto">
            {scans.length === 0 ? (
              <p className="p-6 text-center text-xs text-[#747474]">No scans triggered yet.</p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                  <tr>
                    <th className="px-4 py-2 font-medium">Repo</th>
                    <th className="px-4 py-2 font-medium">Trigger</th>
                    <th className="px-4 py-2 font-medium">Findings</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A2A2A]/70">
                  {scans.map((run) => (
                    <tr key={run.id}>
                      <td className="px-4 py-2.5 font-mono text-[#F5F5F5]">
                        {run.repository_name}
                      </td>
                      <td className="px-4 py-2.5 text-[#A0A0A0]">
                        {run.trigger_type}
                        {run.pr_number ? ` #${run.pr_number}` : ""}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[#F5F5F5]">
                        {run.findings_count}
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge tone={run.status === "completed" ? "resolved" : "info"}>
                          {run.status}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>

        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <Webhook className="h-4 w-4 text-[#22E06A]" />
              <h3 className="text-sm font-semibold text-[#F5F5F5]">
                Webhook Deliveries ({webhooks.length})
              </h3>
            </div>
          </CardHeader>
          <div className="overflow-x-auto">
            {webhooks.length === 0 ? (
              <p className="p-6 text-center text-xs text-[#747474]">
                No verified GitHub webhook deliveries received yet.
              </p>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                  <tr>
                    <th className="px-4 py-2 font-medium">Event</th>
                    <th className="px-4 py-2 font-medium">Repository</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#2A2A2A]/70">
                  {webhooks.map((wh) => (
                    <tr key={wh.id}>
                      <td className="px-4 py-2.5 font-mono text-[#F5F5F5]">
                        {wh.event_type}
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[#A0A0A0]">
                        {wh.repository_full_name || "—"}
                      </td>
                      <td className="px-4 py-2.5">
                        <Badge tone={wh.signature_valid ? "resolved" : "critical"}>
                          {wh.status}
                        </Badge>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </Card>
      </div>

      <Modal
        open={connectOpen}
        onClose={() => setConnectOpen(false)}
        title="Connect GitHub Repository"
        description="Bind a repository to this tenant workspace for Gitleaks, Semgrep, and Trivy scanning."
      >
        <form onSubmit={handleConnectRepo} className="space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">
              GitHub Repository URL or owner/repo
            </label>
            <Input
              required
              placeholder="https://github.com/owner/repo or owner/repo"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              className="font-mono"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">Default Branch</label>
            <Input
              required
              value={defaultBranch}
              onChange={(e) => setDefaultBranch(e.target.value)}
              className="font-mono"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">
              Local Checkout Path{" "}
              <span className="text-[#747474]">(relative to server REPOSITORY_ROOT)</span>
            </label>
            <Input
              placeholder="repos/owner__repo"
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              className="font-mono text-xs"
            />
            <p className="text-[11px] text-[#747474]">
              Optional. Leave blank to scan via a customer agent or automatic checkout.
            </p>
          </div>

          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" type="button" onClick={() => setConnectOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" loading={submittingRepo}>
              Connect Repository
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
}
