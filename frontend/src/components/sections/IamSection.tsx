"use client";

import React, { useEffect, useState } from "react";
import { ShieldAlert, UserPlus } from "lucide-react";
import { apiRequest } from "@/lib/api";
import {
  AuditLogEntry,
  PermissionSummary,
  RoleSummary,
  SessionInfo,
  UserProfile,
  UserSummary,
} from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatusBadge,
} from "@/components/ui/Primitives";

interface IamSectionProps {
  token: string;
  currentUser: UserProfile;
}

type AccountType = "IT_USER" | "OT_USER" | "ADMINISTRATOR";

const ACCOUNT_TYPE_OPTIONS: {
  id: AccountType;
  label: string;
  hint: string;
  defaultRole: string;
  eligibleRoles: string[];
}[] = [
  {
    id: "IT_USER",
    label: "IT User",
    hint: "Assigned to IT department (uses IT Login)",
    defaultRole: "soc_analyst",
    eligibleRoles: ["soc_analyst", "auditor"],
  },
  {
    id: "OT_USER",
    label: "OT User",
    hint: "Assigned to OT department (uses OT Login)",
    defaultRole: "ot_operator",
    eligibleRoles: ["ot_operator", "auditor"],
  },
  {
    id: "ADMINISTRATOR",
    label: "Administrator",
    hint: "Assigned to Administration with full platform governance",
    defaultRole: "admin",
    eligibleRoles: ["admin"],
  },
];

const friendlyRole = (role: string) => {
  if (role === "admin") return "Administrator";
  if (role === "soc_analyst") return "IT Security Analyst";
  if (role === "ot_operator") return "OT Operator";
  if (role === "auditor") return "Compliance Auditor";
  return role;
};

export default function IamSection({ token, currentUser }: IamSectionProps) {
  const canViewIam = currentUser.permissions.includes("iam:view");
  const canManageUsers =
    currentUser.role_name === "admin" && currentUser.permissions.includes("iam:manage_users");
  const canManageRoles =
    currentUser.role_name === "admin" && currentUser.permissions.includes("iam:manage_roles");

  const [users, setUsers] = useState<UserSummary[]>([]);
  const [roles, setRoles] = useState<RoleSummary[]>([]);
  const [permissions, setPermissions] = useState<PermissionSummary[]>([]);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);

  const [showAddUser, setShowAddUser] = useState(false);
  const [accountType, setAccountType] = useState<AccountType>("IT_USER");
  const [roleName, setRoleName] = useState("soc_analyst");
  const [selectedPermissions, setSelectedPermissions] = useState<string[]>([]);
  const [fullName, setFullName] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");

  const [activeTab, setActiveTab] = useState<"users" | "roles" | "history">("users");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const loadIamData = async () => {
    if (!canViewIam) return;
    try {
      const [u, r, p, s, a] = await Promise.all([
        apiRequest<UserSummary[]>("/api/iam/users", {}, token),
        apiRequest<RoleSummary[]>("/api/iam/roles", {}, token),
        apiRequest<PermissionSummary[]>("/api/iam/permissions", {}, token),
        apiRequest<SessionInfo[]>("/api/iam/sessions", {}, token),
        apiRequest<AuditLogEntry[]>("/api/iam/audit-logs?limit=30", {}, token),
      ]);
      setUsers(u);
      setRoles(r);
      setPermissions(p);
      setSessions(s);
      setAuditLogs(a);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load user directory.");
    }
  };

  useEffect(() => {
    loadIamData();
  }, [token, canViewIam]);

  useEffect(() => {
    const matchedRole = roles.find((r) => r.role_name === roleName);
    if (matchedRole) {
      setSelectedPermissions(matchedRole.permissions);
    }
  }, [roleName, roles]);

  if (!canViewIam) {
    return (
      <div className="space-y-6">
        <SectionIntro
          title="Identity & Access Management"
          description="Manage users, administrators, IT/OT roles, permissions, and account access."
        />
        <Panel className="p-8 text-center">
          <ShieldAlert className="mx-auto h-8 w-8 text-[#D99524]" />
          <h3 className="mt-3 text-base font-semibold text-[#142B4A]">
            Administrator Access Required
          </h3>
          <p className="mt-1 text-sm text-[#64748B] max-w-md mx-auto">
            Your current role ({friendlyRole(currentUser.role_name)}) follows least-privilege access and cannot view or modify platform user accounts.
          </p>
        </Panel>
      </div>
    );
  }

  const handleSelectAccountType = (type: AccountType) => {
    setAccountType(type);
    const meta = ACCOUNT_TYPE_OPTIONS.find((o) => o.id === type)!;
    setRoleName(meta.defaultRole);
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setSubmitting(true);
    try {
      const targetRole = roles.find((r) => r.role_name === roleName);
      if (
        canManageRoles &&
        targetRole &&
        JSON.stringify([...selectedPermissions].sort()) !==
          JSON.stringify([...targetRole.permissions].sort())
      ) {
        await apiRequest<RoleSummary>(
          `/api/iam/roles/${targetRole.role_id}/permissions`,
          {
            method: "PUT",
            body: JSON.stringify({ permission_codes: selectedPermissions }),
          },
          token
        );
      }

      await apiRequest<UserSummary>(
        "/api/iam/users",
        {
          method: "POST",
          body: JSON.stringify({
            username: username.trim(),
            email: email.trim(),
            full_name: fullName.trim(),
            password,
            account_type: accountType,
            role_name: roleName,
          }),
        },
        token
      );

      setUsername("");
      setEmail("");
      setFullName("");
      setPassword("");
      setShowAddUser(false);
      setSuccessMsg(
        `Created ${
          accountType === "ADMINISTRATOR"
            ? "Administrator"
            : accountType === "OT_USER"
            ? "OT User"
            : "IT User"
        } account cleanly and recorded the action in the audit log.`
      );
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create account.");
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleUserStatus = async (u: UserSummary) => {
    setError(null);
    setSuccessMsg(null);
    try {
      await apiRequest<UserSummary>(
        `/api/iam/users/${u.user_id}`,
        {
          method: "PATCH",
          body: JSON.stringify({ is_active: !u.is_active }),
        },
        token
      );
      setSuccessMsg(
        u.is_active
          ? `Deactivated '${u.username}' and revoked active sessions.`
          : `Reactivated '${u.username}'.`
      );
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update user status.");
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setError(null);
    setSuccessMsg(null);
    try {
      await apiRequest(`/api/iam/sessions/${sessionId}/revoke`, { method: "POST" }, token);
      setSuccessMsg("Session access revoked immediately.");
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to revoke session.");
    }
  };

  const handleToggleRolePermission = async (role: RoleSummary, permCode: string) => {
    if (!canManageRoles) return;
    setError(null);
    const has = role.permissions.includes(permCode);
    const next = has
      ? role.permissions.filter((p) => p !== permCode)
      : [...role.permissions, permCode];
    try {
      await apiRequest<RoleSummary>(
        `/api/iam/roles/${role.role_id}/permissions`,
        {
          method: "PUT",
          body: JSON.stringify({ permission_codes: next }),
        },
        token
      );
      setSuccessMsg(`Updated permissions for ${friendlyRole(role.role_name)}.`);
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to update permissions.");
    }
  };

  const currentAccountMeta = ACCOUNT_TYPE_OPTIONS.find((o) => o.id === accountType)!;

  return (
    <div className="space-y-6">
      <SectionIntro
        title="Identity & Access Management"
        description="Manage IT and OT user accounts, create administrators, assign roles and permissions, and review access activity."
        rightSlot={
          canManageUsers && (
            <button
              type="button"
              onClick={() => setShowAddUser((prev) => !prev)}
              className="inline-flex items-center gap-2 rounded-lg bg-[#142B4A] hover:bg-[#243F60] px-4 py-2 text-xs font-semibold text-[#FFFFFF] transition-colors"
            >
              <UserPlus className="h-4 w-4" />
              {showAddUser ? "Cancel" : "Add User"}
            </button>
          )
        }
      />

      {error && (
        <div className="rounded-xl border border-[#D9534F]/40 bg-[#FDF0F0] px-4 py-3 text-xs text-[#B53935]">
          {error}
        </div>
      )}

      {successMsg && (
        <div className="rounded-xl border border-[#24845A]/30 bg-[#EBF7F1] px-4 py-3 text-xs text-[#1D6B49]">
          {successMsg}
        </div>
      )}

      {/* Admin-Only Add User / Administrator Flow */}
      {showAddUser && canManageUsers && (
        <Panel>
          <PanelHeader
            title="Add User or Administrator"
            subtitle="Choose the account type (IT User, OT User, or Administrator), enter details, and confirm role permissions."
          />
          <form onSubmit={handleCreateUser} className="p-5 space-y-5">
            <div>
              <label className="block text-xs font-medium text-[#172B43] mb-2">
                Account Type
              </label>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                {ACCOUNT_TYPE_OPTIONS.map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => handleSelectAccountType(opt.id)}
                    className={`rounded-xl border p-3.5 text-left transition-colors ${
                      accountType === opt.id
                        ? "border-[#142B4A] bg-[#EAF1F8] text-[#142B4A]"
                        : "border-[#DCE4ED] bg-[#FFFFFF] text-[#64748B] hover:text-[#172B43]"
                    }`}
                  >
                    <div className="text-sm font-semibold">{opt.label}</div>
                    <div className="mt-1 text-xs text-[#64748B]">{opt.hint}</div>
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-[#172B43] mb-1.5">
                  Full Name
                </label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="e.g. Maya Patel"
                  className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3 py-2 text-sm text-[#172B43]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#172B43] mb-1.5">
                  Username
                </label>
                <input
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g. ot_engineer_1"
                  className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3 py-2 text-sm text-[#172B43]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#172B43] mb-1.5">
                  Email Address
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="operator@organization.com"
                  className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3 py-2 text-sm text-[#172B43]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#172B43] mb-1.5">
                  Initial Password (min 8 chars)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Set strong password"
                  className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3 py-2 text-sm text-[#172B43]"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-[#172B43] mb-1.5">
                  Assigned Role
                </label>
                <select
                  value={roleName}
                  onChange={(e) => setRoleName(e.target.value)}
                  disabled={accountType === "ADMINISTRATOR"}
                  className="w-full rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-3 py-2 text-sm text-[#172B43] disabled:bg-[#F5F7FA]"
                >
                  {currentAccountMeta.eligibleRoles.map((r) => (
                    <option key={r} value={r}>
                      {friendlyRole(r)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="rounded-xl border border-[#DCE4ED] bg-[#F5F7FA] p-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-[#172B43]">
                  Permissions Granted to {friendlyRole(roleName)}
                </span>
                <span className="text-[#64748B]">{selectedPermissions.length} selected</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {permissions.map((perm) => {
                  const checked = selectedPermissions.includes(perm.permission_code);
                  return (
                    <label
                      key={perm.permission_id}
                      className="flex items-center gap-2 text-xs text-[#64748B] cursor-pointer"
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!canManageRoles}
                        onChange={() =>
                          setSelectedPermissions((prev) =>
                            checked
                              ? prev.filter((p) => p !== perm.permission_code)
                              : [...prev, perm.permission_code]
                          )
                        }
                      />
                      <span className={checked ? "text-[#172B43]" : ""}>
                        {perm.description}
                      </span>
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="flex justify-end gap-3">
              <button
                type="button"
                onClick={() => setShowAddUser(false)}
                className="rounded-lg border border-[#DCE4ED] bg-[#FFFFFF] px-4 py-2 text-xs font-medium text-[#64748B] hover:text-[#172B43]"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="rounded-lg bg-[#142B4A] hover:bg-[#243F60] disabled:opacity-60 px-5 py-2 text-xs font-semibold text-[#FFFFFF]"
              >
                {submitting ? "Creating..." : "Create Account"}
              </button>
            </div>
          </form>
        </Panel>
      )}

      {/* Sub-Navigation Tabs */}
      <div className="flex flex-wrap gap-2">
        {[
          { id: "users" as const, label: `Users & Accounts (${users.length})` },
          { id: "roles" as const, label: `Roles & Permissions (${roles.length})` },
          { id: "history" as const, label: "Sessions & Audit History" },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setActiveTab(t.id)}
            className={`rounded-lg border px-3.5 py-2 text-xs font-medium transition-colors ${
              activeTab === t.id
                ? "border-[#142B4A] bg-[#142B4A] text-[#FFFFFF]"
                : "border-[#DCE4ED] bg-[#FFFFFF] text-[#64748B] hover:text-[#172B43]"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {/* Users Table */}
      {activeTab === "users" && (
        <Panel>
          <PanelHeader
            title="Registered Accounts"
            subtitle="Users separated by IT, OT, and Administrator access."
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#DCE4ED] bg-[#F5F7FA] text-[#64748B]">
                <tr>
                  <th className="py-2.5 px-4 font-medium">User</th>
                  <th className="py-2.5 px-4 font-medium">Access Domain</th>
                  <th className="py-2.5 px-4 font-medium">Role</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium">Last Login</th>
                  {canManageUsers && <th className="py-2.5 px-4 font-medium text-right">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-[#DCE4ED]">
                {users.map((u) => {
                  const isSelf = u.user_id === currentUser.user_id;
                  const domainLabel =
                    u.role_name === "admin"
                      ? "Administrator"
                      : u.role_name === "ot_operator" || u.department.toUpperCase() === "OT"
                      ? "OT Access"
                      : "IT Access";
                  return (
                    <tr key={u.user_id} className="hover:bg-[#F5F7FA]">
                      <td className="py-3 px-4">
                        <div className="font-medium text-[#172B43]">{u.full_name}</div>
                        <div className="text-[#64748B]">
                          {u.username} · {u.email}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <StatusBadge
                          label={domainLabel}
                          tone={
                            u.role_name === "admin"
                              ? "navy"
                              : domainLabel === "OT Access"
                              ? "warn"
                              : "muted"
                          }
                        />
                      </td>
                      <td className="py-3 px-4 text-[#172B43]">{friendlyRole(u.role_name)}</td>
                      <td className="py-3 px-4">
                        <StatusBadge
                          label={u.is_active ? "Active" : "Deactivated"}
                          tone={u.is_active ? "safe" : "critical"}
                        />
                      </td>
                      <td className="py-3 px-4 text-[#64748B] tabular-nums">
                        {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : "Never"}
                      </td>
                      {canManageUsers && (
                        <td className="py-3 px-4 text-right">
                          {isSelf ? (
                            <span className="text-[11px] text-[#64748B]">Current Session</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleToggleUserStatus(u)}
                              className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors ${
                                u.is_active
                                  ? "border-[#D9534F]/40 bg-[#FDF0F0] text-[#B53935] hover:bg-[#FBE2E2]"
                                  : "border-[#24845A]/30 bg-[#EBF7F1] text-[#1D6B49] hover:bg-[#DCF0E6]"
                              }`}
                            >
                              {u.is_active ? "Revoke Access" : "Activate"}
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {/* Roles & Permissions */}
      {activeTab === "roles" && (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {roles.map((r) => (
            <Panel key={r.role_id} className="p-5 space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h4 className="text-sm font-semibold text-[#142B4A]">
                    {friendlyRole(r.role_name)}
                  </h4>
                  <p className="mt-0.5 text-xs text-[#64748B]">{r.description}</p>
                </div>
                <StatusBadge label={`${r.permissions.length} perms`} tone="navy" />
              </div>

              <div className="space-y-1.5 pt-2 border-t border-[#DCE4ED]">
                {permissions.map((p) => {
                  const active = r.permissions.includes(p.permission_code);
                  return (
                    <label
                      key={p.permission_id}
                      className="flex items-center justify-between gap-2 text-xs py-1"
                    >
                      <span className={active ? "text-[#172B43]" : "text-[#94A3B8]"}>
                        {p.description}
                      </span>
                      <input
                        type="checkbox"
                        checked={active}
                        disabled={!canManageRoles}
                        onChange={() => handleToggleRolePermission(r, p.permission_code)}
                      />
                    </label>
                  );
                })}
              </div>
            </Panel>
          ))}
        </div>
      )}

      {/* Sessions & Audit History */}
      {activeTab === "history" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <Panel>
            <PanelHeader
              title="Active & Recent Sessions"
              subtitle="Signed-in sessions bound to IT or OT portals."
            />
            <div className="divide-y divide-[#DCE4ED] max-h-80 overflow-y-auto">
              {sessions.slice(0, 12).map((s) => (
                <div
                  key={s.session_id}
                  className="px-5 py-3 flex items-center justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="font-medium text-[#172B43]">
                      {s.username} · {s.network_zone === "OT_CONTROL_NET" ? "OT Login" : "IT Login"}
                    </div>
                    <div className="text-[#64748B] tabular-nums">
                      Issued {new Date(s.issued_at).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge
                      label={s.is_active ? "Active" : "Revoked"}
                      tone={s.is_active ? "safe" : "muted"}
                    />
                    {canManageUsers && s.is_active && (
                      <button
                        type="button"
                        onClick={() => handleRevokeSession(s.session_id)}
                        className="rounded border border-[#D9534F]/40 bg-[#FDF0F0] px-2 py-1 text-[11px] font-medium text-[#B53935]"
                      >
                        Revoke
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="Access & Admin Audit Log"
              subtitle="Recorded sign-ins, account creation, role edits, and revocations."
            />
            <div className="divide-y divide-[#DCE4ED] max-h-80 overflow-y-auto">
              {auditLogs.slice(0, 15).map((a) => (
                <div
                  key={a.log_id}
                  className="px-5 py-3 flex items-start justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-[#172B43]">{a.user_action}</div>
                    <div className="mt-0.5 text-[#64748B] truncate">
                      {a.username} · {new Date(a.timestamp).toLocaleString()}
                    </div>
                  </div>
                  <StatusBadge
                    label={a.status}
                    tone={
                      a.status === "SUCCESS"
                        ? "safe"
                        : a.status === "WARNING"
                        ? "warn"
                        : "critical"
                    }
                  />
                </div>
              ))}
            </div>
          </Panel>
        </div>
      )}
    </div>
  );
}
