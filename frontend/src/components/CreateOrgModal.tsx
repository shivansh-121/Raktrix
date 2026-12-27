import { useState, type FormEvent } from "react";
import { Building2 } from "lucide-react";
import { Button } from "@/components/ui/Button";
import { Input, Textarea } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";

interface CreateOrgModalProps {
  open: boolean;
  onClose?: () => void;
  dismissible?: boolean;
}

export function CreateOrgModal({
  open,
  onClose,
  dismissible = true,
}: CreateOrgModalProps) {
  const { refreshOrganizations } = useAuth();
  const { pushToast } = useToast();

  const [name, setName] = useState("");
  const [slug, setSlug] = useState("");
  const [description, setDescription] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const created = await api.createOrganization({
        name: name.trim(),
        slug: slug.trim() || undefined,
        description: description.trim() || undefined,
      });
      await refreshOrganizations(created.id);
      pushToast({
        kind: "success",
        title: `Workspace "${created.name}" created`,
      });
      setName("");
      setSlug("");
      setDescription("");
      onClose?.();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Failed to create organization");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={() => {
        if (dismissible && onClose) onClose();
      }}
      title="Create Organization Workspace"
      description="Tenants isolate assets, RBAC memberships, policies, and audit trails."
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        {error && (
          <div className="rounded-md border border-[#FF4D5A]/40 bg-[#FF4D5A]/10 px-3 py-2 text-xs text-[#FF4D5A]">
            {error}
          </div>
        )}

        <div className="space-y-1.5">
          <label className="text-xs font-medium text-[#A0A0A0]">Organization Name</label>
          <Input
            required
            minLength={2}
            placeholder="Acme Security Corp"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>

        <div className="space-y-1.5">
          <label className="text-xs font-medium text-[#A0A0A0]">
            Workspace Slug <span className="text-[#747474]">(optional)</span>
          </label>
          <Input
            pattern="^[a-z0-9\\-]+$"
            placeholder="acme-security"
            value={slug}
            onChange={(e) => setSlug(e.target.value.toLowerCase())}
            className="font-mono"
          />
        </div>

        <div className="space-y-1.5">
          <label className="text-xs font-medium text-[#A0A0A0]">Description</label>
          <Textarea
            rows={2}
            placeholder="Production SaaS control plane and engineering infrastructure"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>

        <div className="flex items-center justify-end gap-2 pt-2">
          {dismissible && onClose && (
            <Button type="button" variant="secondary" onClick={onClose}>
              Cancel
            </Button>
          )}
          <Button type="submit" loading={submitting}>
            <Building2 className="h-3.5 w-3.5" />
            Create Workspace
          </Button>
        </div>
      </form>
    </Modal>
  );
}
