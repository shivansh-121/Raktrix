import { useCallback, useEffect, useState } from "react";
import { Plus, Search, Server, Trash2 } from "lucide-react";
import { Badge, type BadgeTone } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent } from "@/components/ui/Card";
import { Drawer } from "@/components/ui/Drawer";
import { Input, Select, Textarea } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import {
  ASSET_ENV_LABELS,
  ASSET_STATUS_LABELS,
  ASSET_TYPE_LABELS,
  canDeleteAssets,
  canWriteAssets,
  formatUtcDate,
} from "@/lib/utils";
import type {
  Asset,
  AssetCriticality,
  AssetEnvironment,
  AssetStatus,
  AssetType,
} from "@/types/api";

const CRIT_TONE: Record<AssetCriticality, BadgeTone> = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
};

const STATUS_TONE: Record<AssetStatus, BadgeTone> = {
  active: "resolved",
  pending_connection: "info",
  inactive: "neutral",
};

interface AssetsPageProps {
  refreshSignal: number;
  onOpenRegisterAsset: () => void;
}

export function AssetsPage({ refreshSignal, onOpenRegisterAsset }: AssetsPageProps) {
  const { activeOrg } = useAuth();
  const { pushToast } = useToast();

  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearch] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [typeFilter, setTypeFilter] = useState<AssetType | "">("");
  const [envFilter, setEnvFilter] = useState<AssetEnvironment | "">("");
  const [critFilter, setCritFilter] = useState<AssetCriticality | "">("");

  useEffect(() => {
    const timer = window.setTimeout(() => setDebouncedSearch(search), 300);
    return () => window.clearTimeout(timer);
  }, [search]);

  const [selectedAsset, setSelectedAsset] = useState<Asset | null>(null);
  const [editStatus, setEditStatus] = useState<AssetStatus>("active");
  const [editCriticality, setEditCriticality] = useState<AssetCriticality>("medium");
  const [editEnvironment, setEditEnvironment] = useState<AssetEnvironment>("production");
  const [editDescription, setEditDescription] = useState("");
  const [saving, setSaving] = useState(false);

  const [deleteTarget, setDeleteTarget] = useState<Asset | null>(null);
  const [deleting, setDeleting] = useState(false);

  const loadAssets = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    setError(null);
    try {
      const rows = await api.listAssets(activeOrg.id, {
        asset_type: typeFilter,
        environment: envFilter,
        criticality: critFilter,
        search: debouncedSearch,
      });
      setAssets(rows);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to load assets");
    } finally {
      setLoading(false);
    }
  }, [activeOrg, typeFilter, envFilter, critFilter, debouncedSearch]);

  useEffect(() => {
    void loadAssets();
  }, [loadAssets, refreshSignal]);

  const openInspector = (asset: Asset) => {
    setSelectedAsset(asset);
    setEditStatus(asset.status);
    setEditCriticality(asset.criticality);
    setEditEnvironment(asset.environment);
    setEditDescription(asset.description || "");
  };

  const handleSaveChanges = async () => {
    if (!activeOrg || !selectedAsset) return;
    setSaving(true);
    try {
      const updated = await api.updateAsset(activeOrg.id, selectedAsset.id, {
        status: editStatus,
        criticality: editCriticality,
        environment: editEnvironment,
        description: editDescription.trim(),
      });
      setAssets((prev) => prev.map((a) => (a.id === updated.id ? updated : a)));
      setSelectedAsset(updated);
      pushToast({ kind: "success", title: `Updated "${updated.name}"` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to update asset",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setSaving(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!activeOrg || !deleteTarget) return;
    setDeleting(true);
    try {
      await api.deleteAsset(activeOrg.id, deleteTarget.id);
      setAssets((prev) => prev.filter((a) => a.id !== deleteTarget.id));
      if (selectedAsset?.id === deleteTarget.id) setSelectedAsset(null);
      pushToast({ kind: "info", title: `Removed asset "${deleteTarget.name}"` });
      setDeleteTarget(null);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Unable to delete asset",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setDeleting(false);
    }
  };

  if (!activeOrg) return null;

  const canWrite = canWriteAssets(activeOrg.role);
  const canDelete = canDeleteAssets(activeOrg.role);

  return (
    <div className="space-y-4">
      {/* Filter Toolbar */}
      <Card>
        <CardContent className="flex flex-col gap-3 p-4 lg:flex-row lg:items-center">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-[#747474]" />
            <Input
              placeholder="Search asset name or identifier..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="pl-9"
            />
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3 lg:w-[540px]">
            <Select
              aria-label="Filter by category"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value as AssetType | "")}
            >
              <option value="">All Categories</option>
              <option value="repository">GitHub Repository</option>
              <option value="database">Database</option>
              <option value="backend_service">Backend Service</option>
              <option value="api">API Endpoint</option>
              <option value="ai_application">AI Application</option>
            </Select>

            <Select
              aria-label="Filter by environment"
              value={envFilter}
              onChange={(e) => setEnvFilter(e.target.value as AssetEnvironment | "")}
            >
              <option value="">All Environments</option>
              <option value="production">Production</option>
              <option value="staging">Staging</option>
              <option value="development">Development</option>
            </Select>

            <Select
              aria-label="Filter by criticality"
              value={critFilter}
              onChange={(e) => setCritFilter(e.target.value as AssetCriticality | "")}
            >
              <option value="">All Criticalities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </Select>
          </div>
        </CardContent>
      </Card>

      {/* Asset Table */}
      <Card>
        {loading ? (
          <div className="space-y-2 p-4">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-12" />
            ))}
          </div>
        ) : error ? (
          <CardContent className="py-10 text-center text-sm text-[#FF4D5A]">{error}</CardContent>
        ) : assets.length === 0 ? (
          <CardContent className="flex flex-col items-center justify-center py-12 text-center">
            <Server className="mb-3 h-7 w-7 text-[#747474]" />
            <p className="text-sm font-medium text-[#F5F5F5]">No matching assets found</p>
            <p className="mt-1 text-xs text-[#A0A0A0]">
              Register repositories, databases, APIs, or AI services to populate your
              multi-tenant inventory.
            </p>
            {canWrite && (
              <Button size="sm" className="mt-4" onClick={onOpenRegisterAsset}>
                <Plus className="h-3.5 w-3.5" />
                Register Asset
              </Button>
            )}
          </CardContent>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-3 font-medium">Asset</th>
                  <th className="px-4 py-3 font-medium">Category</th>
                  <th className="px-4 py-3 font-medium">Environment</th>
                  <th className="px-4 py-3 font-medium">Criticality</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {assets.map((asset) => (
                  <tr
                    key={asset.id}
                    onClick={() => openInspector(asset)}
                    className="cursor-pointer transition hover:bg-[#191919]/60"
                  >
                    <td className="px-4 py-3">
                      <p className="font-medium text-[#F5F5F5]">{asset.name}</p>
                      <p className="mt-0.5 truncate max-w-xs font-mono text-[11px] text-[#747474]">
                        {asset.identifier}
                      </p>
                    </td>
                    <td className="px-4 py-3 text-[#A0A0A0]">
                      {ASSET_TYPE_LABELS[asset.asset_type]}
                    </td>
                    <td className="px-4 py-3 text-[#A0A0A0]">
                      {ASSET_ENV_LABELS[asset.environment]}
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={CRIT_TONE[asset.criticality]}>
                        {asset.criticality.toUpperCase()}
                      </Badge>
                    </td>
                    <td className="px-4 py-3">
                      <Badge tone={STATUS_TONE[asset.status]}>
                        {ASSET_STATUS_LABELS[asset.status]}
                      </Badge>
                    </td>
                    <td
                      className="px-4 py-3 text-right"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="inline-flex items-center gap-1.5">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => openInspector(asset)}
                        >
                          Inspect
                        </Button>
                        {canDelete && (
                          <button
                            type="button"
                            onClick={() => setDeleteTarget(asset)}
                            className="rounded p-1.5 text-[#747474] hover:bg-[#FF4D5A]/15 hover:text-[#FF4D5A] cursor-pointer"
                            aria-label={`Delete ${asset.name}`}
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

      {/* Asset Detail Drawer */}
      <Drawer
        open={Boolean(selectedAsset)}
        onClose={() => setSelectedAsset(null)}
        title={selectedAsset?.name || "Asset Details"}
        subtitle={selectedAsset?.id}
      >
        {selectedAsset && (
          <div className="space-y-5">
            <div className="rounded-md border border-[#2A2A2A] bg-[#111111] p-4 space-y-2.5 text-xs">
              <div className="flex justify-between">
                <span className="text-[#747474]">Category</span>
                <span className="text-[#F5F5F5]">
                  {ASSET_TYPE_LABELS[selectedAsset.asset_type]}
                </span>
              </div>
              <div className="flex justify-between gap-4">
                <span className="text-[#747474]">Identifier</span>
                <span className="truncate font-mono text-[#22E06A]">
                  {selectedAsset.identifier}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#747474]">Registered</span>
                <span className="font-mono text-[#A0A0A0]">
                  {formatUtcDate(selectedAsset.created_at)}
                </span>
              </div>
            </div>

            <div className="space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-[#A0A0A0]">
                Classification & Lifecycle
              </h3>
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="space-y-1">
                  <label className="text-[11px] text-[#747474]">Status</label>
                  <Select
                    aria-label="Asset status"
                    disabled={!canWrite}
                    value={editStatus}
                    onChange={(e) => setEditStatus(e.target.value as AssetStatus)}
                  >
                    <option value="pending_connection">Pending</option>
                    <option value="active">Active</option>
                    <option value="inactive">Inactive</option>
                  </Select>
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] text-[#747474]">Criticality</label>
                  <Select
                    aria-label="Asset criticality"
                    disabled={!canWrite}
                    value={editCriticality}
                    onChange={(e) =>
                      setEditCriticality(e.target.value as AssetCriticality)
                    }
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </Select>
                </div>
                <div className="space-y-1">
                  <label className="text-[11px] text-[#747474]">Environment</label>
                  <Select
                    aria-label="Asset environment"
                    disabled={!canWrite}
                    value={editEnvironment}
                    onChange={(e) =>
                      setEditEnvironment(e.target.value as AssetEnvironment)
                    }
                  >
                    <option value="production">Production</option>
                    <option value="staging">Staging</option>
                    <option value="development">Development</option>
                  </Select>
                </div>
              </div>

              <div className="space-y-1">
                <label className="text-[11px] text-[#747474]">Description</label>
                <Textarea
                  aria-label="Asset description"
                  rows={3}
                  disabled={!canWrite}
                  value={editDescription}
                  onChange={(e) => setEditDescription(e.target.value)}
                />
              </div>

              {canWrite && (
                <div className="flex justify-end">
                  <Button size="sm" loading={saving} onClick={() => void handleSaveChanges()}>
                    Save Changes
                  </Button>
                </div>
              )}
            </div>
          </div>
        )}
      </Drawer>

      {/* Delete Confirmation Modal */}
      <Modal
        open={Boolean(deleteTarget)}
        onClose={() => setDeleteTarget(null)}
        title="Delete Monitored Asset"
        description="This permanently removes the asset record from the organization."
        maxWidthClass="max-w-md"
      >
        <div className="space-y-4">
          <p className="text-xs text-[#A0A0A0]">
            Confirm removal of{" "}
            <span className="font-semibold text-[#F5F5F5]">{deleteTarget?.name}</span> (
            <span className="font-mono">{deleteTarget?.identifier}</span>).
          </p>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deleting}
              onClick={() => void handleConfirmDelete()}
            >
              Delete Asset
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
