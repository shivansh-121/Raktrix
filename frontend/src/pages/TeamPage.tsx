import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Building2, Plus, Trash2, UserPlus } from "lucide-react";
import { Badge } from "@/components/ui/Badge";
import { Button } from "@/components/ui/Button";
import { Card, CardContent, CardHeader } from "@/components/ui/Card";
import { Input, Select, Textarea } from "@/components/ui/Input";
import { Modal } from "@/components/ui/Modal";
import { Skeleton } from "@/components/ui/Skeleton";
import { useAuth } from "@/context/AuthContext";
import { useToast } from "@/context/ToastContext";
import { ApiError, api } from "@/lib/api";
import { canManageOrg, formatUtcDate, ROLE_LABELS } from "@/lib/utils";
import type { Member, MembershipRole } from "@/types/api";

interface TeamPageProps {
  onOpenCreateOrg: () => void;
}

const ALL_ROLES: MembershipRole[] = [
  "owner",
  "admin",
  "developer",
  "security_analyst",
  "viewer",
];

export function TeamPage({ onOpenCreateOrg }: TeamPageProps) {
  const { user, activeOrg, refreshOrganizations } = useAuth();
  const { pushToast } = useToast();

  const [members, setMembers] = useState<Member[]>([]);
  const [loading, setLoading] = useState(true);

  const [orgName, setOrgName] = useState("");
  const [orgDesc, setOrgDesc] = useState("");
  const [savingOrg, setSavingOrg] = useState(false);

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<MembershipRole>("developer");
  const [inviting, setInviting] = useState(false);

  const [deleteOrgOpen, setDeleteOrgOpen] = useState(false);
  const [deletingOrg, setDeletingOrg] = useState(false);

  const loadMembers = useCallback(async () => {
    if (!activeOrg) return;
    setLoading(true);
    try {
      const list = await api.listMembers(activeOrg.id);
      setMembers(list);
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to load members",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setLoading(false);
    }
  }, [activeOrg, pushToast]);

  useEffect(() => {
    if (activeOrg) {
      setOrgName(activeOrg.name);
      setOrgDesc(activeOrg.description || "");
      void loadMembers();
    }
  }, [activeOrg, loadMembers]);

  if (!activeOrg) return null;

  const isOwner = activeOrg.role === "owner";
  const isAdminOrOwner = canManageOrg(activeOrg.role);

  const handleUpdateOrg = async (e: FormEvent) => {
    e.preventDefault();
    setSavingOrg(true);
    try {
      await api.updateOrganization(activeOrg.id, {
        name: orgName.trim(),
        description: orgDesc.trim(),
      });
      await refreshOrganizations(activeOrg.id);
      pushToast({ kind: "success", title: "Organization updated" });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to update organization",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setSavingOrg(false);
    }
  };

  const handleInviteMember = async (e: FormEvent) => {
    e.preventDefault();
    setInviting(true);
    try {
      const added = await api.addMember(activeOrg.id, {
        email: inviteEmail.trim(),
        role: inviteRole,
      });
      setMembers((prev) => [...prev, added]);
      setInviteEmail("");
      pushToast({ kind: "success", title: `Added ${added.email} as ${ROLE_LABELS[added.role]}` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Could not add member",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setInviting(false);
    }
  };

  const handleRoleChange = async (memberUserId: string, newRole: MembershipRole) => {
    try {
      const updated = await api.updateMemberRole(activeOrg.id, memberUserId, newRole);
      setMembers((prev) => prev.map((m) => (m.user_id === memberUserId ? updated : m)));
      pushToast({ kind: "success", title: `Updated role for ${updated.email}` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Role update failed",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  const handleRemoveMember = async (member: Member) => {
    try {
      await api.removeMember(activeOrg.id, member.user_id);
      setMembers((prev) => prev.filter((m) => m.user_id !== member.user_id));
      pushToast({ kind: "info", title: `Removed ${member.email}` });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Could not remove member",
        description: err instanceof ApiError ? err.message : undefined,
      });
    }
  };

  const handleDeleteOrg = async () => {
    setDeletingOrg(true);
    try {
      await api.deleteOrganization(activeOrg.id);
      setDeleteOrgOpen(false);
      await refreshOrganizations();
      pushToast({ kind: "info", title: "Organization deleted" });
    } catch (err) {
      pushToast({
        kind: "error",
        title: "Failed to delete organization",
        description: err instanceof ApiError ? err.message : undefined,
      });
    } finally {
      setDeletingOrg(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Organization Details */}
        <Card className="lg:col-span-2">
          <CardHeader>
            <div className="flex items-center gap-2">
              <Building2 className="h-4 w-4 text-[#22E06A]" />
              <h2 className="text-sm font-semibold text-[#F5F5F5]">
                Organization Workspace
              </h2>
            </div>
            <Button variant="secondary" size="sm" onClick={onOpenCreateOrg}>
              <Plus className="h-3.5 w-3.5" />
              New Organization
            </Button>
          </CardHeader>
          <CardContent>
            <form onSubmit={handleUpdateOrg} className="space-y-4">
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <label htmlFor="team-org-name" className="text-xs text-[#A0A0A0]">Name</label>
                  <Input
                    id="team-org-name"
                    aria-label="Organization Name"
                    required
                    disabled={!isAdminOrOwner}
                    value={orgName}
                    onChange={(e) => setOrgName(e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <label htmlFor="team-org-slug" className="text-xs text-[#A0A0A0]">Tenant Slug & UUID</label>
                  <Input
                    id="team-org-slug"
                    aria-label="Tenant Slug and UUID"
                    disabled
                    value={`${activeOrg.slug} (${activeOrg.id.slice(0, 8)}…)`}
                    className="font-mono text-xs"
                  />
                </div>
              </div>
              <div className="space-y-1.5">
                <label htmlFor="team-org-desc" className="text-xs text-[#A0A0A0]">Description</label>
                <Textarea
                  id="team-org-desc"
                  aria-label="Organization Description"
                  rows={2}
                  disabled={!isAdminOrOwner}
                  value={orgDesc}
                  onChange={(e) => setOrgDesc(e.target.value)}
                />
              </div>
              <div className="flex items-center justify-between pt-1">
                {isOwner ? (
                  <Button
                    type="button"
                    variant="danger"
                    size="sm"
                    onClick={() => setDeleteOrgOpen(true)}
                  >
                    Delete Organization
                  </Button>
                ) : (
                  <span className="text-[11px] text-[#747474]">
                    Only owners or admins can modify workspace metadata.
                  </span>
                )}
                {isAdminOrOwner && (
                  <Button type="submit" size="sm" loading={savingOrg}>
                    Save Workspace
                  </Button>
                )}
              </div>
            </form>
          </CardContent>
        </Card>

        {/* Add Member */}
        <Card>
          <CardHeader>
            <div className="flex items-center gap-2">
              <UserPlus className="h-4 w-4 text-[#22E06A]" />
              <h2 className="text-sm font-semibold text-[#F5F5F5]">Add Team Member</h2>
            </div>
          </CardHeader>
          <CardContent>
            {isAdminOrOwner ? (
              <form onSubmit={handleInviteMember} className="space-y-3.5">
                <div className="space-y-1.5">
                  <label className="text-xs text-[#A0A0A0]">Registered User Email</label>
                  <Input
                    type="email"
                    required
                    placeholder="colleague@company.com"
                    value={inviteEmail}
                    onChange={(e) => setInviteEmail(e.target.value)}
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs text-[#A0A0A0]">RBAC Role</label>
                  <Select
                    aria-label="Invite member RBAC role"
                    value={inviteRole}
                    onChange={(e) => setInviteRole(e.target.value as MembershipRole)}
                  >
                    {ALL_ROLES.filter((r) => isOwner || r !== "owner").map((r) => (
                      <option key={r} value={r}>
                        {ROLE_LABELS[r]}
                      </option>
                    ))}
                  </Select>
                </div>
                <Button type="submit" className="w-full" size="md" loading={inviting}>
                  Add to Organization
                </Button>
              </form>
            ) : (
              <p className="text-xs text-[#A0A0A0]">
                Member invitations require <span className="font-mono">owner</span> or{" "}
                <span className="font-mono">admin</span> permissions.
              </p>
            )}
          </CardContent>
        </Card>
      </div>

      {/* Members Table */}
      <Card>
        <CardHeader>
          <div>
            <h2 className="text-sm font-semibold text-[#F5F5F5]">
              Organization Members ({members.length})
            </h2>
            <p className="text-xs text-[#747474]">
              Least-privilege roles enforced across API endpoints and PostgreSQL RLS context.
            </p>
          </div>
        </CardHeader>

        {loading ? (
          <div className="space-y-2 p-4">
            <Skeleton className="h-10" />
            <Skeleton className="h-10" />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#2A2A2A] bg-[#0A0A0A] text-[11px] uppercase text-[#747474]">
                <tr>
                  <th className="px-4 py-3 font-medium">Member</th>
                  <th className="px-4 py-3 font-medium">Role</th>
                  <th className="px-4 py-3 font-medium">Joined</th>
                  <th className="px-4 py-3 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#2A2A2A]/70">
                {members.map((member) => {
                  const isSelf = member.user_id === user?.id;
                  return (
                    <tr key={member.id} className="hover:bg-[#191919]/40">
                      <td className="px-4 py-3">
                        <p className="font-medium text-[#F5F5F5]">
                          {member.full_name || member.email}{" "}
                          {isSelf && <Badge tone="info">You</Badge>}
                        </p>
                        <p className="font-mono text-[11px] text-[#747474]">{member.email}</p>
                      </td>
                      <td className="px-4 py-3">
                        {isOwner && !isSelf ? (
                          <Select
                            aria-label={`Role for ${member.email}`}
                            value={member.role}
                            onChange={(e) =>
                              void handleRoleChange(
                                member.user_id,
                                e.target.value as MembershipRole
                              )
                            }
                            className="w-44 py-1 text-xs"
                          >
                            {ALL_ROLES.map((r) => (
                              <option key={r} value={r}>
                                {ROLE_LABELS[r]}
                              </option>
                            ))}
                          </Select>
                        ) : (
                          <Badge tone={member.role === "owner" ? "resolved" : "neutral"}>
                            {ROLE_LABELS[member.role]}
                          </Badge>
                        )}
                      </td>
                      <td className="px-4 py-3 font-mono text-[#747474]">
                        {formatUtcDate(member.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        {(isOwner || isSelf || (isAdminOrOwner && member.role !== "owner" && member.role !== "admin")) && (
                          <button
                            type="button"
                            onClick={() => void handleRemoveMember(member)}
                            className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs text-[#A0A0A0] hover:bg-[#FF4D5A]/15 hover:text-[#FF4D5A] cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            {isSelf ? "Leave" : "Remove"}
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Modal
        open={deleteOrgOpen}
        onClose={() => setDeleteOrgOpen(false)}
        title="Delete Organization"
        description="This permanently removes the workspace, memberships, assets, and audit logs."
        maxWidthClass="max-w-md"
      >
        <div className="space-y-4">
          <p className="text-xs text-[#A0A0A0]">
            Are you sure you want to delete{" "}
            <span className="font-semibold text-[#F5F5F5]">{activeOrg.name}</span>?
          </p>
          <div className="flex justify-end gap-2">
            <Button variant="secondary" size="sm" onClick={() => setDeleteOrgOpen(false)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              size="sm"
              loading={deletingOrg}
              onClick={() => void handleDeleteOrg()}
            >
              Confirm Delete
            </Button>
          </div>
        </div>
      </Modal>
    </div>
  );
}
