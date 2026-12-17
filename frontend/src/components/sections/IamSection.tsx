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
    hint: "Assigned to IT department",
    defaultRole: "soc_analyst",
    eligibleRoles: ["soc_analyst", "auditor"],
  },
  {
    id: "OT_USER",
    label: "OT User",
    hint: "Assigned to OT department",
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

const formatLastLogin = (rawTimestamp?: string | null): string => {
  if (!rawTimestamp) return "Never";
  const normalized = rawTimestamp.trim().replace(" ", "T");
  if (!normalized) return "Never";
  const hasTimezone = /(?:Z|[+-]\d{2}:\d{2})$/i.test(normalized);
  const parsed = new Date(hasTimezone ? normalized : `${normalized}Z`);
  if (Number.isNaN(parsed.getTime())) return "Never";
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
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
  const [loadingIam, setLoadingIam] = useState(true);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const loadIamData = async () => {
    if (!canViewIam) {
      setLoadingIam(false);
      return;
    }
    setLoadingIam(true);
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
    } finally {
      setLoadingIam(false);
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
          eyebrow="Objective 04 · Secure Identity Governance"
          title="Identity & Access Management"
          description="Manage IT and OT user accounts, administrators, roles, and access audits."
        />
        <Panel className="p-8 text-center">
          <ShieldAlert className="mx-auto h-8 w-8 text-amber-400" />
          <h3 className="mt-3 text-base font-semibold text-slate-100">
            Administrator Access Required
          </h3>
          <p className="mt-1 text-sm text-slate-400 max-w-md mx-auto">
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
        eyebrow="Objective 04 · Secure Identity Governance"
        title="Identity & Access Management"
        description="Manage IT and OT user accounts, create administrators, assign roles and permissions, and audit activity."
        rightSlot={
          canManageUsers && (
            <button
              type="button"
              onClick={() => setShowAddUser((prev) => !prev)}
              className="inline-flex items-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-semibold text-white transition-colors"
            >
              <UserPlus className="h-4 w-4" />
              {showAddUser ? "Cancel" : "Add User"}
            </button>
          )
        }
      />

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {successMsg && (
        <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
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
              <label className="block text-xs font-medium text-slate-300 mb-2">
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
                        ? "border-blue-500 bg-blue-500/15 text-slate-100"
                        : "border-slate-800 bg-[#090d16] text-slate-400 hover:text-slate-200"
                    }`}
                  >
                    <div className="text-sm font-semibold">{opt.label}</div>
                    <div className="mt-1 text-xs text-slate-400">{opt.hint}</div>
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Full Name
                </label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="e.g. Maya Patel"
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Username
                </label>
                <input
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g. ot_engineer_1"
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Email Address
                </label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="operator@organization.com"
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Initial Password (min 8 chars)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Set strong password"
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Assigned Role
                </label>
                <select
                  value={roleName}
                  onChange={(e) => setRoleName(e.target.value)}
                  disabled={accountType === "ADMINISTRATOR"}
                  className="w-full rounded-lg border border-slate-800 bg-[#090d16] px-3 py-2 text-sm text-slate-100 disabled:opacity-60"
                >
                  {currentAccountMeta.eligibleRoles.map((r) => (
                    <option key={r} value={r}>
                      {friendlyRole(r)}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#090d16] p-4 space-y-2.5">
              <div className="flex items-center justify-between text-xs">
                <span className="font-medium text-slate-200">
                  Permissions Granted to {friendlyRole(roleName)}
                </span>
                <span className="text-slate-400">{selectedPermissions.length} selected</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                {permissions.map((perm) => {
                  const checked = selectedPermissions.includes(perm.permission_code);
                  return (
                    <label
                      key={perm.permission_id}
                      className="flex items-center gap-2 text-xs text-slate-400 cursor-pointer"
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
                      <span className={checked ? "text-slate-200" : ""}>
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
                className="rounded-lg border border-slate-700 bg-[#090d16] px-4 py-2 text-xs font-medium text-slate-300 hover:text-slate-100"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 px-5 py-2 text-xs font-semibold text-white"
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
                ? "border-blue-500 bg-blue-600 text-white"
                : "border-slate-800 bg-[#0f1624] text-slate-400 hover:text-slate-200"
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
              <thead className="border-b border-slate-800 bg-[#090d16] text-slate-400">
                <tr>
                  <th className="py-2.5 px-4 font-medium">User</th>
                  <th className="py-2.5 px-4 font-medium">Access Domain</th>
                  <th className="py-2.5 px-4 font-medium">Role</th>
                  <th className="py-2.5 px-4 font-medium">Status</th>
                  <th className="py-2.5 px-4 font-medium">Last Login</th>
                  {canManageUsers && <th className="py-2.5 px-4 font-medium text-right">Action</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {loadingIam && users.length === 0 ? (
                  <tr>
                    <td
                      colSpan={canManageUsers ? 6 : 5}
                      className="py-8 px-4 text-center text-xs text-slate-400"
                    >
                      Loading IAM accounts...
                    </td>
                  </tr>
                ) : users.length === 0 ? (
                  <tr>
                    <td
                      colSpan={canManageUsers ? 6 : 5}
                      className="py-8 px-4 text-center text-xs text-slate-400"
                    >
                      No user accounts found.
                    </td>
                  </tr>
                ) : (
                  users.map((u) => {
                  const isSelf = u.user_id === currentUser.user_id;
                  const domainLabel =
                    u.role_name === "admin"
                      ? "Administrator"
                      : u.role_name === "ot_operator" || u.department.toUpperCase() === "OT"
                      ? "OT Access"
                      : "IT Access";
                  return (
                    <tr key={u.user_id} className="hover:bg-slate-800/35">
                      <td className="py-3 px-4">
                        <div className="font-medium text-slate-100">{u.full_name}</div>
                        <div className="text-slate-400">
                          {u.username} · {u.email}
                        </div>
                      </td>
                      <td className="py-3 px-4">
                        <StatusBadge
                          label={domainLabel}
                          variant={
                            u.role_name === "admin"
                              ? "blue"
                              : domainLabel === "OT Access"
                              ? "amber"
                              : "slate"
                          }
                        />
                      </td>
                      <td className="py-3 px-4 text-slate-200">{friendlyRole(u.role_name)}</td>
                      <td className="py-3 px-4">
                        <StatusBadge
                          label={u.is_active ? "Active" : "Deactivated"}
                          variant={u.is_active ? "emerald" : "rose"}
                        />
                      </td>
                      <td className="py-3 px-4 font-mono text-slate-400 tabular-nums">
                        {formatLastLogin(u.last_login_at)}
                      </td>
                      {canManageUsers && (
                        <td className="py-3 px-4 text-right">
                          {isSelf ? (
                            <span className="text-[11px] text-slate-500">Current Session</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() => handleToggleUserStatus(u)}
                              className={`rounded-lg border px-2.5 py-1 text-xs font-medium transition-colors ${
                                u.is_active
                                  ? "border-rose-500/40 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20"
                                  : "border-emerald-500/35 bg-emerald-500/10 text-emerald-300 hover:bg-emerald-500/20"
                              }`}
                            >
                              {u.is_active ? "Revoke Access" : "Activate"}
                            </button>
                          )}
                        </td>
                      )}
                    </tr>
                  );
                })
                )}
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
                  <h4 className="text-sm font-semibold text-blue-300">
                    {friendlyRole(r.role_name)}
                  </h4>
                  <p className="mt-0.5 text-xs text-slate-400">{r.description}</p>
                </div>
                <StatusBadge label={`${r.permissions.length} perms`} variant="blue" />
              </div>

              <div className="space-y-1.5 pt-2 border-t border-slate-800">
                {permissions.map((p) => {
                  const active = r.permissions.includes(p.permission_code);
                  return (
                    <label
                      key={p.permission_id}
                      className="flex items-center justify-between gap-2 text-xs py-1"
                    >
                      <span className={active ? "text-slate-200" : "text-slate-500"}>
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
            <div className="divide-y divide-slate-800/70 max-h-80 overflow-y-auto">
              {sessions.slice(0, 12).map((s) => (
                <div
                  key={s.session_id}
                  className="px-5 py-3 flex items-center justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="font-medium text-slate-100">
                      {s.username} · {s.network_zone}
                    </div>
                    <div className="text-slate-400 tabular-nums">
                      Issued {new Date(s.issued_at).toLocaleString()}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <StatusBadge
                      label={s.is_active ? "Active" : "Revoked"}
                      variant={s.is_active ? "emerald" : "slate"}
                    />
                    {canManageUsers && s.is_active && (
                      <button
                        type="button"
                        onClick={() => handleRevokeSession(s.session_id)}
                        className="rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] font-medium text-rose-300"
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
            <div className="divide-y divide-slate-800/70 max-h-80 overflow-y-auto">
              {auditLogs.slice(0, 15).map((a) => (
                <div
                  key={a.log_id}
                  className="px-5 py-3 flex items-start justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-medium text-slate-100">{a.user_action}</div>
                    <div className="mt-0.5 text-slate-400 truncate">
                      {a.username} · {new Date(a.timestamp).toLocaleString()}
                    </div>
                  </div>
                  <StatusBadge
                    label={a.status}
                    variant={
                      a.status === "SUCCESS"
                        ? "emerald"
                        : a.status === "WARNING"
                        ? "amber"
                        : "rose"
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
