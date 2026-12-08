"use client";

import React, { useEffect, useState } from "react";
import {
  Ban,
  CheckCircle2,
  FileSearch,
  KeyRound,
  Shield,
  UserPlus,
  Users,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import {
  AuditLogEntry,
  PermissionSummary,
  RoleSummary,
  SessionInfo,
  UserSummary,
} from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatCard,
  StatusBadge,
} from "@/components/ui/Primitives";

interface IamSectionProps {
  token: string;
}

type IamTab = "users" | "roles" | "sessions" | "audit";

export default function IamSection({ token }: IamSectionProps) {
  const [tab, setTab] = useState<IamTab>("users");
  const [users, setUsers] = useState<UserSummary[]>([]);
  const [roles, setRoles] = useState<RoleSummary[]>([]);
  const [permissions, setPermissions] = useState<PermissionSummary[]>([]);
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);
  const [auditSearch, setAuditSearch] = useState("");

  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [fullName, setFullName] = useState("");
  const [password, setPassword] = useState("");
  const [roleName, setRoleName] = useState("soc_analyst");
  const [clearance, setClearance] = useState("L2_OPERATOR");
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const loadIamData = async () => {
    try {
      const [u, r, p, s, a] = await Promise.all([
        apiRequest<UserSummary[]>("/api/iam/users", {}, token),
        apiRequest<RoleSummary[]>("/api/iam/roles", {}, token),
        apiRequest<PermissionSummary[]>("/api/iam/permissions", {}, token),
        apiRequest<SessionInfo[]>("/api/iam/sessions", {}, token),
        apiRequest<AuditLogEntry[]>("/api/iam/audit-logs?limit=80", {}, token),
      ]);
      setUsers(u);
      setRoles(r);
      setPermissions(p);
      setSessions(s);
      setAuditLogs(a);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load IAM directory.");
    }
  };

  useEffect(() => {
    loadIamData();
  }, [token]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    try {
      await apiRequest<UserSummary>(
        "/api/iam/users",
        {
          method: "POST",
          body: JSON.stringify({
            username,
            email,
            full_name: fullName,
            password,
            role_name: roleName,
            clearance_level: clearance,
          }),
        },
        token
      );
      setUsername("");
      setEmail("");
      setFullName("");
      setPassword("");
      setSuccessMsg("Identity provisioned with salted bcrypt password hash.");
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create user.");
    }
  };

  const handleToggleUserActive = async (u: UserSummary) => {
    setError(null);
    try {
      await apiRequest<UserSummary>(
        `/api/iam/users/${u.user_id}`,
        {
          method: "PATCH",
          body: JSON.stringify({ is_active: !u.is_active }),
        },
        token
      );
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update user status.");
    }
  };

  const handleToggleRolePermission = async (role: RoleSummary, permCode: string) => {
    setError(null);
    setSuccessMsg(null);
    const hasPerm = role.permissions.includes(permCode);
    const nextPerms = hasPerm
      ? role.permissions.filter((p) => p !== permCode)
      : [...role.permissions, permCode];
    try {
      await apiRequest<RoleSummary>(
        `/api/iam/roles/${role.role_id}/permissions`,
        {
          method: "PUT",
          body: JSON.stringify({ permission_codes: nextPerms }),
        },
        token
      );
      setSuccessMsg(`Updated permissions for role '${role.role_name}'.`);
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update role permissions.");
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    setError(null);
    try {
      await apiRequest(`/api/iam/sessions/${sessionId}/revoke`, { method: "POST" }, token);
      await loadIamData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to revoke session.");
    }
  };

  const activeSessionsCount = sessions.filter((s) => s.is_active).length;
  const filteredAudits = auditLogs.filter((l) => {
    if (!auditSearch.trim()) return true;
    const q = auditSearch.toLowerCase();
    return (
      l.username.toLowerCase().includes(q) ||
      l.event_type.toLowerCase().includes(q) ||
      l.user_action.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 4 · Secure Identity Governance"
        title="Identity & Access Management"
        description="Manages enterprise operators, bcrypt-hashed credentials, RBAC role-permission bindings, JTI-bound JWT sessions, and immutable MySQL security audit trails."
      />

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <StatCard
          label="Provisioned Users"
          value={users.length}
          hint={`${users.filter((u) => u.is_active).length} active accounts`}
          tone="blue"
          icon={<Users className="h-4 w-4" />}
        />
        <StatCard
          label="Active Sessions"
          value={activeSessionsCount}
          hint={`${sessions.length} total tracked`}
          tone="teal"
          icon={<KeyRound className="h-4 w-4" />}
        />
        <StatCard
          label="RBAC Roles / Perms"
          value={`${roles.length} / ${permissions.length}`}
          hint="Granular scope matrix"
          tone="neutral"
          icon={<Shield className="h-4 w-4" />}
        />
        <StatCard
          label="Audit Events"
          value={auditLogs.length}
          hint="Latest MySQL trail"
          tone="emerald"
          icon={<FileSearch className="h-4 w-4" />}
        />
      </div>

      {/* IAM Sub-View Navigation */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-3">
        {[
          { id: "users", label: "Users & Provisioning" },
          { id: "roles", label: "Roles & Permissions Matrix" },
          { id: "sessions", label: "Session Monitoring" },
          { id: "audit", label: "Security Audit Logs" },
        ].map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id as IamTab)}
            className={`px-3.5 py-2 rounded-lg text-xs font-medium border transition-colors ${
              tab === t.id
                ? "border-blue-500/40 bg-blue-500/10 text-blue-300"
                : "border-slate-800 bg-[#0f1624] text-slate-400 hover:text-slate-200"
            }`}
          >
            {t.label}
          </button>
        ))}
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}
      {successMsg && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300">
          {successMsg}
        </div>
      )}

      {/* TAB 1: Users & Provisioning */}
      {tab === "users" && (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <Panel>
            <PanelHeader
              title="Provision New Identity"
              subtitle="Passwords are salted and hashed with bcrypt (12 rounds)."
            />
            <form onSubmit={handleCreateUser} className="p-5 space-y-3">
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Username (e.g. analyst_1)"
                className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Email (e.g. analyst@resinet.local)"
                className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Full name"
                className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              />
              <input
                type="password"
                required
                minLength={8}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Password (min 8 chars)"
                className="w-full rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              />
              <div className="grid grid-cols-2 gap-2.5">
                <select
                  value={roleName}
                  onChange={(e) => setRoleName(e.target.value)}
                  className="rounded-lg border border-slate-700/80 bg-[#090d16] px-2.5 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                >
                  {roles.map((r) => (
                    <option key={r.role_id} value={r.role_name}>
                      {r.role_name}
                    </option>
                  ))}
                </select>
                <select
                  value={clearance}
                  onChange={(e) => setClearance(e.target.value)}
                  className="rounded-lg border border-slate-700/80 bg-[#090d16] px-2.5 py-2 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
                >
                  <option value="L1_STANDARD">L1_STANDARD</option>
                  <option value="L2_OPERATOR">L2_OPERATOR</option>
                  <option value="L3_ELEVATED">L3_ELEVATED</option>
                  <option value="L4_CRITICAL">L4_CRITICAL</option>
                </select>
              </div>
              <button
                type="submit"
                className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-medium py-2.5 transition-colors"
              >
                <UserPlus className="h-3.5 w-3.5" />
                Provision User Account
              </button>
            </form>
          </Panel>

          <Panel className="xl:col-span-2">
            <PanelHeader
              title="Enterprise User Directory"
              subtitle="Disabling an account immediately revokes all active JWT sessions."
            />
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0b101b] text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Identity</th>
                    <th className="px-4 py-2.5 font-medium">Role</th>
                    <th className="px-4 py-2.5 font-medium">Clearance</th>
                    <th className="px-4 py-2.5 font-medium">Baseline Trust</th>
                    <th className="px-4 py-2.5 font-medium">Status</th>
                    <th className="px-4 py-2.5 font-medium">Control</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {users.map((u) => (
                    <tr key={u.user_id} className="hover:bg-slate-800/30">
                      <td className="px-4 py-2.5">
                        <div className="font-medium text-slate-200">{u.username}</div>
                        <div className="text-[11px] text-slate-500">{u.email}</div>
                      </td>
                      <td className="px-4 py-2.5">
                        <StatusBadge label={u.role_name} variant="blue" />
                      </td>
                      <td className="px-4 py-2.5 font-mono text-slate-300">{u.clearance_level}</td>
                      <td className="px-4 py-2.5 font-mono tabular-nums">{u.trust_baseline}</td>
                      <td className="px-4 py-2.5">
                        {u.is_active ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400">
                            <CheckCircle2 className="h-3.5 w-3.5" /> Active
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-rose-400">
                            <Ban className="h-3.5 w-3.5" /> Disabled
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-2.5">
                        <button
                          type="button"
                          onClick={() => handleToggleUserActive(u)}
                          className="px-2.5 py-1 rounded-md border border-slate-700 hover:border-blue-500/50 text-slate-300 text-[11px] transition-colors"
                        >
                          {u.is_active ? "Disable" : "Activate"}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      )}

      {/* TAB 2: Roles & Permissions Matrix */}
      {tab === "roles" && (
        <Panel>
          <PanelHeader
            title="RBAC Role-Permission Matrix"
            subtitle="Click any permission cell to grant or revoke scope access for a role (requires iam:manage_roles)."
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0b101b] text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3 font-medium">Permission Code</th>
                  <th className="px-4 py-3 font-medium">Scope</th>
                  {roles.map((r) => (
                    <th key={r.role_id} className="px-4 py-3 font-mono text-center text-blue-300">
                      {r.role_name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {permissions.map((perm) => (
                  <tr key={perm.permission_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5">
                      <div className="font-mono text-slate-200">{perm.permission_code}</div>
                      <div className="text-[11px] text-slate-500">{perm.description}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge label={perm.resource_scope} variant="slate" />
                    </td>
                    {roles.map((r) => {
                      const assigned = r.permissions.includes(perm.permission_code);
                      return (
                        <td key={`${r.role_id}-${perm.permission_id}`} className="px-4 py-2.5 text-center">
                          <button
                            type="button"
                            onClick={() => handleToggleRolePermission(r, perm.permission_code)}
                            className={`inline-flex items-center justify-center h-6 w-14 rounded text-[11px] font-mono border transition-colors ${
                              assigned
                                ? "border-teal-500/40 bg-teal-500/15 text-teal-300 hover:bg-teal-500/25"
                                : "border-slate-800 bg-[#090d16] text-slate-500 hover:text-slate-300"
                            }`}
                          >
                            {assigned ? "GRANT" : "—"}
                          </button>
                        </td>
                      );
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {/* TAB 3: Session Monitoring */}
      {tab === "sessions" && (
        <Panel>
          <PanelHeader
            title="Active & Historical JWT Sessions"
            subtitle="Track origin zone, device posture score, MFA claim, and revoke active tokens immediately."
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0b101b] text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Operator</th>
                  <th className="px-4 py-2.5 font-medium">Network Zone</th>
                  <th className="px-4 py-2.5 font-medium">Posture</th>
                  <th className="px-4 py-2.5 font-medium">MFA</th>
                  <th className="px-4 py-2.5 font-medium">Issued</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {sessions.map((s) => (
                  <tr key={s.session_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5">
                      <div className="text-slate-200 font-medium">{s.username}</div>
                      <div className="text-[11px] font-mono text-slate-500">{s.role_name}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{s.network_zone}</td>
                    <td className="px-4 py-2.5 font-mono tabular-nums">{s.device_posture_score}%</td>
                    <td className="px-4 py-2.5">{s.mfa_verified ? "Verified" : "Unverified"}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-400 tabular-nums">
                      {new Date(s.issued_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        label={s.is_active ? "ACTIVE" : "REVOKED"}
                        variant={s.is_active ? "emerald" : "slate"}
                      />
                    </td>
                    <td className="px-4 py-2.5">
                      {s.is_active && (
                        <button
                          type="button"
                          onClick={() => handleRevokeSession(s.session_id)}
                          className="text-rose-400 hover:text-rose-300 text-[11px] font-medium underline"
                        >
                          Revoke Session
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}

      {/* TAB 4: Audit Logs */}
      {tab === "audit" && (
        <Panel>
          <PanelHeader
            title="Authentication & Security Audit Log"
            subtitle="Immutable trail of logins, RBAC denials, Zero-Trust decisions, and adaptive model updates."
            action={
              <input
                type="text"
                value={auditSearch}
                onChange={(e) => setAuditSearch(e.target.value)}
                placeholder="Filter by actor or event..."
                className="rounded-lg border border-slate-700/80 bg-[#090d16] px-3 py-1.5 text-xs text-slate-200 focus:border-blue-500 focus:outline-none"
              />
            }
          />
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0b101b] text-slate-400 sticky top-0 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-2.5 font-medium">Timestamp</th>
                  <th className="px-4 py-2.5 font-medium">Event Type</th>
                  <th className="px-4 py-2.5 font-medium">Actor</th>
                  <th className="px-4 py-2.5 font-medium">Action</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredAudits.map((log) => (
                  <tr key={log.log_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 font-mono text-slate-400 tabular-nums">
                      {new Date(log.timestamp).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-blue-300">{log.event_type}</td>
                    <td className="px-4 py-2.5 text-slate-200">{log.username}</td>
                    <td className="px-4 py-2.5 text-slate-400 max-w-lg truncate">
                      {log.user_action}
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusBadge
                        label={log.status}
                        variant={
                          log.status === "SUCCESS"
                            ? "emerald"
                            : log.status === "WARNING"
                            ? "amber"
                            : "rose"
                        }
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}
