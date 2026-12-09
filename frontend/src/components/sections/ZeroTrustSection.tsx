"use client";

import React, { useEffect, useState } from "react";
import {
  Activity,
  ArrowDown,
  CheckCircle2,
  KeyRound,
  Laptop,
  Network,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  XCircle,
} from "lucide-react";
import { apiRequest } from "@/lib/api";
import { ZeroTrustPolicy } from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatusBadge,
} from "@/components/ui/Primitives";

interface ZeroTrustSectionProps {
  token: string;
}

const VERIFICATION_FACTORS = [
  {
    icon: UserCheck,
    title: "User Identity",
    question: "Is the user authenticated?",
    detail: "Verifies valid credentials and active session binding for IT or OT access.",
  },
  {
    icon: KeyRound,
    title: "User Permissions",
    question: "Is the user authorised to access the requested resource?",
    detail: "Applies role-based least privilege so users only reach approved IT or OT functions.",
  },
  {
    icon: Laptop,
    title: "Device Security",
    question: "Is the device in an acceptable security state?",
    detail: "Checks endpoint posture before allowing sensitive operations or administration.",
  },
  {
    icon: ShieldCheck,
    title: "Multi-Factor Authentication (MFA)",
    question: "Has additional identity verification been completed?",
    detail: "Requires verified MFA for privileged actions and critical infrastructure access.",
  },
  {
    icon: Network,
    title: "Network Context",
    question: "Is the connection coming from an authorised network zone?",
    detail: "Separates IT networks, OT control networks, VPN remote access, and untrusted origins.",
  },
  {
    icon: Activity,
    title: "Behaviour",
    question: "Is the activity suspicious or unusual?",
    detail: "Lowers trust automatically if recent anomalies or failed login attempts are observed.",
  },
];

const FLOW_STEPS = [
  { step: "1", title: "Access Request", note: "User or service requests an IT or OT operation." },
  { step: "2", title: "Identity Verification", note: "Validates authenticated user account and active session." },
  { step: "3", title: "Permission Verification", note: "Confirms the user's role grants access to the resource." },
  { step: "4", title: "Device and MFA Verification", note: "Checks device security posture and MFA status." },
  { step: "5", title: "Risk Evaluation", note: "Evaluates network zone and recent suspicious behaviour." },
  { step: "6", title: "Access Decision", note: "Produces an enforceable ALLOW, STEP_UP_REQUIRED, or DENY outcome." },
];

export default function ZeroTrustSection({ token }: ZeroTrustSectionProps) {
  const [policies, setPolicies] = useState<ZeroTrustPolicy[]>([]);

  useEffect(() => {
    apiRequest<ZeroTrustPolicy[]>("/api/zero-trust/policies", {}, token)
      .then(setPolicies)
      .catch(() => {
        // non-blocking policy status overview
      });
  }, [token]);

  const activePolicies = policies.filter((p) => p.is_enabled).length;

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow="Objective 03 · Never Trust, Always Verify"
        title="Zero-Trust Security"
        description="How ResiNet-IDAM protects IT and OT infrastructure by enforcing continuous backend verification on every access request."
        rightSlot={
          <StatusBadge
            label={
              policies.length > 0
                ? `${activePolicies}/${policies.length} Policies Enforced`
                : "Default-Deny Backend Active"
            }
            variant="emerald"
          />
        }
      />

      {/* Highlighted Core Principle Banner */}
      <Panel className="border-blue-500/35 bg-gradient-to-r from-blue-500/10 via-[#0f1624] to-teal-500/10 p-6">
        <div className="text-[11px] font-semibold uppercase tracking-widest text-teal-400">
          Core Security Principle
        </div>
        <h3 className="mt-1.5 text-xl font-bold tracking-tight text-slate-50">
          &ldquo;Never trust automatically. Always verify.&rdquo;
        </h3>
        <p className="mt-2 max-w-3xl text-sm text-slate-300 leading-relaxed">
          No user, device, or connection is trusted simply because it originates inside an internal IT or OT network. Every protected operation is verified by the backend before access is granted.
        </p>
      </Panel>

      {/* What, Why, How */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <Panel className="p-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-blue-300">What is Zero Trust?</h3>
          <p className="text-xs text-slate-300 leading-relaxed">
            Zero Trust replaces implicit network trust with continuous verification of identity, permissions, device health, network zone, and behaviour for every access request.
          </p>
        </Panel>

        <Panel className="p-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-teal-300">Why it matters for IT and OT</h3>
          <p className="text-xs text-slate-300 leading-relaxed">
            Converged critical infrastructures connect corporate IT networks with industrial OT controls. Zero Trust prevents compromised credentials from moving laterally into OT systems.
          </p>
        </Panel>

        <Panel className="p-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-blue-300">How ResiNet-IDAM applies it</h3>
          <p className="text-xs text-slate-300 leading-relaxed">
            Every protected API call enforces session-bound JWT validation, RBAC permission guards, IT/OT login separation, and the backend Zero-Trust Policy Decision Point using default-deny rules.
          </p>
        </Panel>
      </div>

      {/* Verification Flow + Verification Factors & Decisions */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        <Panel className="lg:col-span-5">
          <PanelHeader
            title="Access Verification Flow"
            subtitle="Step-by-step backend check evaluated before granting access."
          />
          <div className="p-5 flex flex-col items-stretch">
            {FLOW_STEPS.map((item, idx) => (
              <React.Fragment key={item.step}>
                <div
                  className={`rounded-xl border px-4 py-3 flex items-start gap-3 ${
                    idx === FLOW_STEPS.length - 1
                      ? "border-blue-500/40 bg-blue-500/10"
                      : "border-slate-800 bg-[#0b101b]"
                  }`}
                >
                  <span className="h-6 w-6 shrink-0 rounded-full bg-blue-600 text-white text-xs font-semibold flex items-center justify-center">
                    {item.step}
                  </span>
                  <div>
                    <div className="text-xs font-semibold text-slate-100">{item.title}</div>
                    <div className="text-xs text-slate-400 mt-0.5">{item.note}</div>
                  </div>
                </div>
                {idx < FLOW_STEPS.length - 1 && (
                  <div className="flex justify-center py-1 text-slate-500">
                    <ArrowDown className="h-4 w-4" />
                  </div>
                )}
              </React.Fragment>
            ))}
          </div>
        </Panel>

        <div className="lg:col-span-7 space-y-5">
          <Panel>
            <PanelHeader
              title="Factors Verified Before Granting Access"
              subtitle="Six continuous trust signals checked for protected IT and OT requests."
            />
            <div className="p-5 grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              {VERIFICATION_FACTORS.map((factor) => {
                const Icon = factor.icon;
                return (
                  <div
                    key={factor.title}
                    className="rounded-xl border border-slate-800 bg-[#0b101b] p-3.5 space-y-1.5"
                  >
                    <div className="flex items-center gap-2 text-xs font-semibold text-blue-300">
                      <Icon className="h-4 w-4 text-teal-400" />
                      {factor.title}
                    </div>
                    <div className="text-xs font-medium text-slate-100">{factor.question}</div>
                    <p className="text-xs text-slate-400 leading-relaxed">{factor.detail}</p>
                  </div>
                );
              })}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="Final Access Decisions"
              subtitle="Every access verification ends in one of three enforceable outcomes."
            />
            <div className="p-5 space-y-3">
              <div className="rounded-xl border border-emerald-500/35 bg-emerald-500/10 p-3.5 flex items-center gap-3">
                <CheckCircle2 className="h-5 w-5 shrink-0 text-emerald-400" />
                <div>
                  <span className="font-mono text-xs font-semibold text-emerald-300">ALLOW</span>
                  <span className="text-xs text-slate-200"> — Access is granted.</span>
                </div>
              </div>

              <div className="rounded-xl border border-amber-500/35 bg-amber-500/10 p-3.5 flex items-center gap-3">
                <ShieldAlert className="h-5 w-5 shrink-0 text-amber-400" />
                <div>
                  <span className="font-mono text-xs font-semibold text-amber-300">STEP_UP_REQUIRED</span>
                  <span className="text-xs text-slate-200"> — Additional verification is required.</span>
                </div>
              </div>

              <div className="rounded-xl border border-rose-500/35 bg-rose-500/10 p-3.5 flex items-center gap-3">
                <XCircle className="h-5 w-5 shrink-0 text-rose-400" />
                <div>
                  <span className="font-mono text-xs font-semibold text-rose-300">DENY</span>
                  <span className="text-xs text-slate-200"> — Access is rejected.</span>
                </div>
              </div>
            </div>
          </Panel>
        </div>
      </div>

      {/* Concise Enforced Policies Overview */}
      {policies.length > 0 && (
        <Panel>
          <PanelHeader
            title="Enforced Security Policies"
            subtitle="Active backend Zero-Trust policy rules stored in MySQL."
          />
          <div className="p-5 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3.5">
            {policies.map((pol) => (
              <div
                key={pol.policy_id}
                className="rounded-xl border border-slate-800 bg-[#0b101b] p-4 space-y-2 text-xs"
              >
                <div className="flex items-start justify-between gap-2">
                  <span className="font-semibold text-slate-100">
                    {pol.policy_name.replace(/_/g, " ")}
                  </span>
                  <StatusBadge
                    label={pol.is_enabled ? "Enforced" : "Paused"}
                    variant={pol.is_enabled ? "emerald" : "amber"}
                  />
                </div>
                <p className="text-slate-400 leading-relaxed">{pol.description}</p>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  <StatusBadge label={`Min Trust ${pol.min_trust_score}`} variant="blue" />
                  <StatusBadge
                    label={pol.require_mfa ? "MFA Required" : "MFA Optional"}
                    variant={pol.require_mfa ? "teal" : "slate"}
                  />
                </div>
              </div>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
