import { useState, type FormEvent } from "react";
import { Server } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Input, Select, Textarea } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import type {
  Asset,
  AssetCriticality,
  AssetEnvironment,
  AssetStatus,
  AssetType,
} from "@/types/api";

interface RegisterAssetModalProps {
  open: boolean;
  orgId: string;
  defaultType?: AssetType;
  onClose: () => void;
  onCreated: (asset: Asset) => void;
}

export function RegisterAssetModal({
  open,
  orgId,
  defaultType = "repository",
  onClose,
  onCreated,
}: RegisterAssetModalProps) {
  const { pushToast } = useToast();

  const [name, setName] = useState("");
  const [assetType, setAssetType] = useState<AssetType>(defaultType);
  const [environment, setEnvironment] = useState<AssetEnvironment>("production");
  const [criticality, setCriticality] = useState<AssetCriticality>("high");
  const [status, setStatus] = useState<AssetStatus>("pending_connection");
  const [identifier, setIdentifier] = useState("");
  const [description, setDescription] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const created = await api.createAsset(orgId, {
        name: name.trim(),
        asset_type: assetType,
        environment,
        criticality,
        status,
        identifier: identifier.trim(),
        description: description.trim() || undefined,
      });
      pushToast({
        kind: "success",
        title: `Registered asset "${created.name}"`,
      });
      setName("");
      setIdentifier("");
      setDescription("");
      onCreated(created);
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to register asset");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Register Monitored Asset"
      description="Catalog repositories, databases, services, APIs, or AI applications in this workspace."
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {error && (
          <div className="rounded-md border border-[#FF4D5A]/40 bg-[#FF4D5A]/10 px-3 py-2 text-xs text-[#FF4D5A]">
            {error}
          </div>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">Asset Name</label>
            <Input
              required
              minLength={2}
              placeholder="Core Billing API"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">Category</label>
            <Select
              aria-label="Asset category"
              value={assetType}
              onChange={(e) => setAssetType(e.target.value as AssetType)}
            >
              <option value="repository">GitHub Repository</option>
              <option value="database">Database</option>
              <option value="backend_service">Backend Service</option>
              <option value="api">API Endpoint</option>
              <option value="ai_application">AI Application</option>
            </Select>
          </div>
        </div>

        <div className="space-y-1.5">
          <label className="text-xs font-medium text-[#A0A0A0]">
            Technical Identifier
          </label>
          <Input
            required
            placeholder="github.com/org/repo or postgres://prod-cluster:5432/app"
            value={identifier}
            onChange={(e) => setIdentifier(e.target.value)}
            className="font-mono text-xs"
          />
          <p className="text-[11px] text-[#747474]">
            Never include passwords, tokens, or connection secrets in asset identifiers.
          </p>
        </div>

        <div className="grid gap-4 sm:grid-cols-3">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">Environment</label>
            <Select
              aria-label="Asset environment"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as AssetEnvironment)}
            >
              <option value="production">Production</option>
              <option value="staging">Staging</option>
              <option value="development">Development</option>
            </Select>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">Criticality</label>
            <Select
              aria-label="Asset criticality"
              value={criticality}
              onChange={(e) => setCriticality(e.target.value as AssetCriticality)}
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </Select>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-[#A0A0A0]">Status</label>
            <Select
              aria-label="Asset status"
              value={status}
              onChange={(e) => setStatus(e.target.value as AssetStatus)}
            >
              <option value="pending_connection">Pending Connection</option>
              <option value="active">Active</option>
              <option value="inactive">Inactive</option>
            </Select>
          </div>
        </div>

        <div className="space-y-1.5">
          <label className="text-xs font-medium text-[#A0A0A0]">Description</label>
          <Textarea
            rows={2}
            placeholder="Ownership, data classification, or scope notes"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>

        <div className="flex justify-end gap-2 pt-2">
          <Button type="button" variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" loading={submitting}>
            <Server className="h-3.5 w-3.5" />
            Register Asset
          </Button>
        </div>
      </form>
    </Modal>
  );
}
