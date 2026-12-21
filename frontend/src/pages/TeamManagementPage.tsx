import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  Building2,
  Check,
  Copy,
  Link2,
  RefreshCw,
  Shield,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";
import { EmptyState } from "@/components/common/EmptyState";
import {
  Alert,
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Dialog,
  Input,
  Select,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui";
import { useSentinelStore } from "@/hooks/useSentinelStore";
import type {
  CreateInvitationResponse,
  InviteableRole,
  OrganizationInvitationItem,
  OrganizationMemberItem,
} from "@/types/api";

function roleBadgeVariant(role: string): "indigo" | "emerald" | "neutral" {
  if (role === "owner") return "indigo";
  if (role === "admin") return "emerald";
  return "neutral";
}

function roleLabel(role: string): string {
  if (role === "owner") return "Owner";
  if (role === "admin") return "Admin";
  return "Member (Engineer / Analyst)";
}

export function TeamManagementPage() {
  const {
    user,
    userRole,
    organizations,
    switchOrganization,
    orgContextStatus,
    orgContextMessage,
    hindsightBankId,
    actionLoading,
    actionError,
    clearActionError,
    listOrganizationMembers,
    listInvitations,
    createInvitation,
    revokeInvitation,
    updateMemberRole,
    removeMember,
    createPersonalWorkspace,
  } = useSentinelStore();

  const activeOrgId = user?.organizationId ?? "";
  const canManageInvites = userRole === "owner" || userRole === "admin";
  const isOwner = userRole === "owner";

  const [members, setMembers] = useState<OrganizationMemberItem[]>([]);
  const [orgName, setOrgName] = useState<string | null>(user?.organizationName ?? null);
  const [invitations, setInvitations] = useState<OrganizationInvitationItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [successNotice, setSuccessNotice] = useState<string | null>(null);

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<InviteableRole>("member");
  const [latestInvite, setLatestInvite] = useState<CreateInvitationResponse | null>(null);
  const [copiedInvite, setCopiedInvite] = useState(false);
  const [recoveryWorkspaceName, setRecoveryWorkspaceName] = useState("");
  const inviteSubmittingRef = useRef(false);
  const recoverySubmittingRef = useRef(false);
  const loadRequestIdRef = useRef(0);

  const [roleDialogMember, setRoleDialogMember] = useState<OrganizationMemberItem | null>(null);
  const [pendingNewRole, setPendingNewRole] = useState<InviteableRole>("member");
  const [removeDialogMember, setRemoveDialogMember] = useState<OrganizationMemberItem | null>(null);
  const [revokeDialogInvite, setRevokeDialogInvite] =
    useState<OrganizationInvitationItem | null>(null);

  const loadTeamData = useCallback(async () => {
    if (!activeOrgId) return;
    const reqId = ++loadRequestIdRef.current;
    setLoading(true);
    setLocalError(null);
    try {
      const membersRes = await listOrganizationMembers(activeOrgId);
      if (reqId !== loadRequestIdRef.current) return;
      if (membersRes) {
        setMembers(membersRes.items);
        setOrgName(membersRes.organization_name ?? user?.organizationName ?? null);
      }
      if (canManageInvites) {
        const invitesRes = await listInvitations(activeOrgId);
        if (reqId !== loadRequestIdRef.current) return;
        if (invitesRes) {
          setInvitations(invitesRes.items);
        }
      } else {
        setInvitations([]);
      }
    } finally {
      if (reqId === loadRequestIdRef.current) {
        setLoading(false);
      }
    }
  }, [activeOrgId, canManageInvites, listInvitations, listOrganizationMembers, user?.organizationName]);

  useEffect(() => {
    loadRequestIdRef.current += 1;
    setLatestInvite(null);
    setCopiedInvite(false);
    setSuccessNotice(null);
    setLocalError(null);
    clearActionError();
    if (orgContextStatus === "resolved" && activeOrgId) {
      void loadTeamData();
    } else {
      setMembers([]);
      setInvitations([]);
      setLoading(false);
    }
  }, [activeOrgId, clearActionError, loadTeamData, orgContextStatus]);

  useEffect(() => {
    if (!isOwner && inviteRole !== "member") {
      setInviteRole("member");
    }
  }, [inviteRole, isOwner]);

  const handleInviteSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!canManageInvites || inviteSubmittingRef.current || actionLoading) return;
    const cleanedEmail = inviteEmail.trim().toLowerCase();
    if (!cleanedEmail || !cleanedEmail.includes("@")) {
      setLocalError("Enter a valid recipient email address.");
      return;
    }
    inviteSubmittingRef.current = true;
    setLocalError(null);
    setSuccessNotice(null);
    try {
      const created = await createInvitation(
        { email: cleanedEmail, role: isOwner ? inviteRole : "member" },
        activeOrgId,
      );
      if (created) {
        setLatestInvite(created);
        setCopiedInvite(false);
        setInviteEmail("");
        setSuccessNotice(
          `Invitation created for ${created.invitation.email} (${roleLabel(created.invitation.role)}).`,
        );
        await loadTeamData();
      }
    } finally {
      inviteSubmittingRef.current = false;
    }
  };

  const handleCopyInviteLink = async () => {
    if (!latestInvite) return;
    const url = `${window.location.origin}${latestInvite.invite_path}`;
    try {
      await navigator.clipboard.writeText(url);
      setCopiedInvite(true);
    } catch {
      setLocalError("Clipboard copy failed. Select and copy the link manually.");
    }
  };

  const handleConfirmRoleChange = async () => {
    if (!roleDialogMember || !isOwner) return;
    setLocalError(null);
    setSuccessNotice(null);
    const updated = await updateMemberRole(roleDialogMember.user_id, pendingNewRole, activeOrgId);
    if (updated) {
      setSuccessNotice(
        `Updated role for ${roleDialogMember.full_name || roleDialogMember.email || roleDialogMember.user_id} to ${roleLabel(updated.role)}.`,
      );
      setRoleDialogMember(null);
      await loadTeamData();
    }
  };

  const handleConfirmRemoveMember = async () => {
    if (!removeDialogMember) return;
    setLocalError(null);
    setSuccessNotice(null);
    const removed = await removeMember(removeDialogMember.user_id, activeOrgId);
    if (removed) {
      setSuccessNotice(
        `Removed ${removeDialogMember.full_name || removeDialogMember.email || removeDialogMember.user_id} from this organization.`,
      );
      setRemoveDialogMember(null);
      await loadTeamData();
    }
  };

  const handleConfirmRevokeInvite = async () => {
    if (!revokeDialogInvite) return;
    setLocalError(null);
    setSuccessNotice(null);
    const revoked = await revokeInvitation(revokeDialogInvite.invitation_id, activeOrgId);
    if (revoked) {
      setSuccessNotice(`Revoked pending invitation for ${revoked.email}.`);
      setRevokeDialogInvite(null);
      await loadTeamData();
    }
  };

  const handleCreatePersonalWorkspace = async (e: FormEvent) => {
    e.preventDefault();
    if (recoverySubmittingRef.current || actionLoading) return;
    recoverySubmittingRef.current = true;
    setLocalError(null);
    setSuccessNotice(null);
    try {
      const created = await createPersonalWorkspace(recoveryWorkspaceName.trim() || undefined);
      if (created) {
        setRecoveryWorkspaceName("");
        setSuccessNotice(
          `Created personal workspace ${created.name || created.organization_id}.`,
        );
      }
    } finally {
      recoverySubmittingRef.current = false;
    }
  };

  if (orgContextStatus === "missing_membership" || orgContextStatus === "lookup_error") {
    return (
      <div className="space-y-4">
        <Alert
          variant="error"
          title={
            orgContextStatus === "missing_membership"
              ? "Organization Membership Required"
              : "Organization Verification Failed"
          }
        >
          {orgContextMessage ??
            "Your account does not belong to any organization yet. Accept an invitation or ask an administrator to add your user to organization_members."}
        </Alert>

        {orgContextStatus === "missing_membership" ? (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <Building2 className="h-4 w-4 text-accent" aria-hidden="true" />
                <span>Create Personal Workspace (Recovery Path)</span>
              </CardTitle>
              <CardDescription>
                If an invitation expired or was revoked before you confirmed your email, you can
                provision a dedicated personal organization for your verified account. This option
                is only available while you belong to zero organizations.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              {localError || actionError ? (
                <Alert variant="error" title="Could Not Create Workspace">
                  {localError ?? actionError}
                </Alert>
              ) : null}
              <form
                onSubmit={(e) => void handleCreatePersonalWorkspace(e)}
                className="grid gap-3 sm:grid-cols-[1fr_auto]"
              >
                <Input
                  aria-label="Personal workspace name"
                  placeholder="My Security Workspace (optional)"
                  value={recoveryWorkspaceName}
                  onChange={(e) => setRecoveryWorkspaceName(e.target.value)}
                />
                <Button type="submit" loading={actionLoading}>
                  Create Personal Workspace
                </Button>
              </form>
            </CardContent>
          </Card>
        ) : null}
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Building2 className="h-4 w-4 text-accent" aria-hidden="true" />
              <span>{orgName || user?.organizationName || "Active Organization"}</span>
            </CardTitle>
            <CardDescription className="mt-1 space-y-1">
              <span className="block font-mono text-xs text-secondary">
                Org ID: {activeOrgId || "Unavailable"} · Bank:{" "}
                {hindsightBankId ?? "Unavailable"}
              </span>
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {userRole ? (
              <Badge variant={roleBadgeVariant(userRole)}>
                <Shield className="h-3 w-3" aria-hidden="true" />
                <span>Your role: {roleLabel(userRole)}</span>
              </Badge>
            ) : null}
            {organizations.length > 1 ? (
              <Select
                aria-label="Switch active organization"
                value={activeOrgId}
                onChange={(e) => switchOrganization(e.target.value)}
                className="w-auto min-w-[200px]"
              >
                {organizations.map((org) => (
                  <option key={org.organization_id} value={org.organization_id}>
                    {(org.name || `Org ${org.organization_id.slice(0, 8)}`) + ` (${org.role})`}
                  </option>
                ))}
              </Select>
            ) : null}
            <Button
              variant="outline"
              size="sm"
              disabled={loading || !activeOrgId}
              onClick={() => void loadTeamData()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              <span>Refresh</span>
            </Button>
          </div>
        </CardHeader>
      </Card>

      {localError ? (
        <Alert variant="error" title="Team Management Notice">
          {localError}
        </Alert>
      ) : null}

      {successNotice ? (
        <Alert variant="success" title="Updated">
          {successNotice}
        </Alert>
      ) : null}

      {canManageInvites ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <UserPlus className="h-4 w-4 text-accent" aria-hidden="true" />
              <span>Invite Team Member</span>
            </CardTitle>
            <CardDescription>
              Invited engineers and analysts join this existing organization directly without
              creating a new workspace. Tokens are hashed (SHA-256) and valid for 72 hours.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <form
              onSubmit={(e) => void handleInviteSubmit(e)}
              className="grid gap-3 sm:grid-cols-[1fr_240px_auto]"
            >
              <Input
                aria-label="Invite email address"
                type="email"
                placeholder="engineer@company.com"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                required
              />
              <Select
                aria-label="Invitation role"
                value={isOwner ? inviteRole : "member"}
                onChange={(e) => setInviteRole(e.target.value as InviteableRole)}
                disabled={!isOwner}
              >
                <option value="member">Member (Engineer / Analyst)</option>
                {isOwner ? <option value="admin">Admin</option> : null}
              </Select>
              <Button type="submit" loading={actionLoading} disabled={!activeOrgId}>
                <UserPlus className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Create Invite</span>
              </Button>
            </form>

            {latestInvite ? (
              <Alert variant="info" title="One-Time Invitation Link Created">
                <div className="space-y-2">
                  <p className="text-xs">{latestInvite.notice}</p>
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="max-w-full overflow-x-auto rounded bg-[var(--bg-canvas)] px-2 py-1 font-mono text-xs text-primary">
                      {`${window.location.origin}${latestInvite.invite_path}`}
                    </code>
                    <Button size="sm" variant="outline" onClick={() => void handleCopyInviteLink()}>
                      {copiedInvite ? (
                        <Check className="h-3.5 w-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="h-3.5 w-3.5" />
                      )}
                      <span>{copiedInvite ? "Copied" : "Copy link"}</span>
                    </Button>
                  </div>
                </div>
              </Alert>
            ) : null}
          </CardContent>
        </Card>
      ) : null}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Users className="h-4 w-4 text-accent" aria-hidden="true" />
            <span>Team Members ({members.length})</span>
          </CardTitle>
          <CardDescription>
            {canManageInvites
              ? "Owners can manage member and admin roles; admins can manage members. The owner account is protected from removal or demotion."
              : "Read-only roster for your organization. Contact an owner or admin to invite teammates or adjust roles."}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {loading && members.length === 0 ? (
            <p className="text-xs text-secondary">Loading organization members...</p>
          ) : members.length === 0 ? (
            <EmptyState
              icon={Users}
              title="No members loaded"
              description="Refresh to load verified organization memberships from the backend."
            />
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Member</TableHead>
                  {canManageInvites ? <TableHead>Email</TableHead> : null}
                  <TableHead>Role</TableHead>
                  <TableHead>Joined</TableHead>
                  {canManageInvites ? <TableHead className="text-right">Actions</TableHead> : null}
                </TableRow>
              </TableHeader>
              <TableBody>
                {members.map((member) => {
                  const isRowOwner = member.role === "owner";
                  const canRemoveRow =
                    !isRowOwner && (isOwner || member.role === "member");
                  const canEditRole = isOwner && !isRowOwner;
                  const nextRole: InviteableRole = member.role === "admin" ? "member" : "admin";

                  return (
                    <TableRow key={member.user_id}>
                      <TableCell className="font-medium text-primary">
                        {member.full_name || `User ${member.user_id.slice(0, 8)}`}
                        {member.user_id === user?.id ? (
                          <span className="ml-2 text-[10px] font-mono text-secondary">(you)</span>
                        ) : null}
                      </TableCell>
                      {canManageInvites ? (
                        <TableCell className="font-mono text-xs text-secondary">
                          {member.email || "Hidden"}
                        </TableCell>
                      ) : null}
                      <TableCell>
                        <Badge variant={roleBadgeVariant(member.role)}>
                          {roleLabel(member.role)}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-secondary">
                        {new Date(member.joined_at).toLocaleDateString()}
                      </TableCell>
                      {canManageInvites ? (
                        <TableCell className="text-right">
                          {isRowOwner ? (
                            <span className="text-xs text-secondary">Protected</span>
                          ) : (
                            <div className="flex justify-end gap-2">
                              {canEditRole ? (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  disabled={actionLoading}
                                  onClick={() => {
                                    setRoleDialogMember(member);
                                    setPendingNewRole(nextRole);
                                  }}
                                >
                                  Make {nextRole === "admin" ? "Admin" : "Member"}
                                </Button>
                              ) : null}
                              {canRemoveRow ? (
                                <Button
                                  size="sm"
                                  variant="outline"
                                  disabled={actionLoading}
                                  onClick={() => setRemoveDialogMember(member)}
                                >
                                  <Trash2 className="h-3.5 w-3.5 text-rose-400" />
                                  <span>Remove</span>
                                </Button>
                              ) : null}
                            </div>
                          )}
                        </TableCell>
                      ) : null}
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {canManageInvites ? (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Link2 className="h-4 w-4 text-accent" aria-hidden="true" />
              <span>Pending Invitations ({invitations.length})</span>
            </CardTitle>
            <CardDescription>
              Token hashes are never returned by the API. Revoke any invitation that should no
              longer be accepted.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {invitations.length === 0 ? (
              <EmptyState
                icon={Link2}
                title="No pending invitations"
                description="Create an invitation above to add engineers or analysts to this organization."
              />
            ) : (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Email</TableHead>
                    <TableHead>Role</TableHead>
                    <TableHead>Expires</TableHead>
                    <TableHead>Status</TableHead>
                    <TableHead className="text-right">Action</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {invitations.map((invite) => {
                    const canRevoke = isOwner || invite.role === "member";
                    return (
                      <TableRow key={invite.invitation_id}>
                        <TableCell className="font-mono text-xs text-primary">
                          {invite.email}
                        </TableCell>
                        <TableCell>
                          <Badge variant={roleBadgeVariant(invite.role)}>
                            {roleLabel(invite.role)}
                          </Badge>
                        </TableCell>
                        <TableCell className="text-xs text-secondary">
                          {new Date(invite.expires_at).toLocaleString()}
                        </TableCell>
                        <TableCell>
                          <Badge variant="amber">{invite.status}</Badge>
                        </TableCell>
                        <TableCell className="text-right">
                          {canRevoke ? (
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={actionLoading}
                              onClick={() => setRevokeDialogInvite(invite)}
                            >
                              Revoke
                            </Button>
                          ) : (
                            <span className="text-xs text-secondary">Owner only</span>
                          )}
                        </TableCell>
                      </TableRow>
                    );
                  })}
                </TableBody>
              </Table>
            )}
          </CardContent>
        </Card>
      ) : null}

      <Dialog
        open={Boolean(roleDialogMember)}
        onClose={() => setRoleDialogMember(null)}
        title="Confirm Role Change"
        description="Role updates take effect immediately on all backend API and RLS checks."
        footer={
          <>
            <Button variant="outline" onClick={() => setRoleDialogMember(null)}>
              Cancel
            </Button>
            <Button loading={actionLoading} onClick={() => void handleConfirmRoleChange()}>
              Confirm Role Change
            </Button>
          </>
        }
      >
        <p className="text-sm text-primary">
          Change{" "}
          <strong>
            {roleDialogMember?.full_name || roleDialogMember?.email || roleDialogMember?.user_id}
          </strong>{" "}
          to <strong>{roleLabel(pendingNewRole)}</strong>?
        </p>
      </Dialog>

      <Dialog
        open={Boolean(removeDialogMember)}
        onClose={() => setRemoveDialogMember(null)}
        variant="danger"
        title="Remove Organization Member"
        description="This immediately revokes access to this organization's incidents, analyses, and Hindsight memory."
        footer={
          <>
            <Button variant="outline" onClick={() => setRemoveDialogMember(null)}>
              Cancel
            </Button>
            <Button loading={actionLoading} onClick={() => void handleConfirmRemoveMember()}>
              Confirm Removal
            </Button>
          </>
        }
      >
        <p className="text-sm text-primary">
          Remove{" "}
          <strong>
            {removeDialogMember?.full_name ||
              removeDialogMember?.email ||
              removeDialogMember?.user_id}
          </strong>{" "}
          from <strong>{orgName || activeOrgId}</strong>?
        </p>
      </Dialog>

      <Dialog
        open={Boolean(revokeDialogInvite)}
        onClose={() => setRevokeDialogInvite(null)}
        variant="danger"
        title="Revoke Pending Invitation"
        description="The invitation token will immediately become unusable."
        footer={
          <>
            <Button variant="outline" onClick={() => setRevokeDialogInvite(null)}>
              Cancel
            </Button>
            <Button loading={actionLoading} onClick={() => void handleConfirmRevokeInvite()}>
              Confirm Revoke
            </Button>
          </>
        }
      >
        <p className="text-sm text-primary">
          Revoke the pending invitation for{" "}
          <strong className="font-mono">{revokeDialogInvite?.email}</strong>?
        </p>
      </Dialog>
    </div>
  );
}
