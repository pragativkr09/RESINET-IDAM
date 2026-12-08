"use client";

import React from "react";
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
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatusBadge,
} from "@/components/ui/Primitives";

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

export default function ZeroTrustSection() {
  return (
    <div className="space-y-6">
      <SectionIntro
        title="Zero-Trust Security"
        description="Understand how ResiNet-IDAM protects IT and OT systems by verifying every access request automatically on the backend."
        rightSlot={<StatusBadge label="Backend Enforcement Active" tone="safe" />}
      />

      {/* Core Principle Banner */}
      <Panel className="border-[#142B4A]/25 bg-[#EAF1F8] p-6">
        <div className="text-xs font-semibold uppercase tracking-wider text-[#243F60]">
          Core Principle
        </div>
        <h3 className="mt-1 text-xl font-semibold text-[#142B4A]">
          &ldquo;Never trust automatically. Always verify.&rdquo;
        </h3>
        <p className="mt-2 max-w-3xl text-sm text-[#172B43] leading-relaxed">
          No user, device, or connection is trusted simply because it originates inside a corporate or industrial network. Every protected IT and OT operation is verified before access is granted.
        </p>
      </Panel>

      {/* What, Why, How */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <Panel className="p-5 space-y-2">
          <h3 className="text-base font-semibold text-[#142B4A]">What is Zero Trust?</h3>
          <p className="text-sm text-[#64748B] leading-relaxed">
            Zero Trust is a security model that replaces implicit network trust with continuous verification of identity, permissions, device health, location, and behaviour for every request.
          </p>
        </Panel>

        <Panel className="p-5 space-y-2">
          <h3 className="text-base font-semibold text-[#142B4A]">Why it matters for IT and OT</h3>
          <p className="text-sm text-[#64748B] leading-relaxed">
            Modern critical infrastructures connect corporate IT networks with industrial OT systems. Zero Trust stops compromised accounts from moving freely between IT and sensitive OT controls.
          </p>
        </Panel>

        <Panel className="p-5 space-y-2">
          <h3 className="text-base font-semibold text-[#142B4A]">How ResiNet-IDAM applies it</h3>
          <p className="text-sm text-[#64748B] leading-relaxed">
            Every protected API action passes through backend JWT session checks, role-permission guards, IT/OT login separation, and the Zero-Trust Policy Decision Point using default-deny rules.
          </p>
        </Panel>
      </div>

      {/* Verification Flow + Decision Meanings */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Clean Step-by-Step Verification Flow */}
        <Panel className="lg:col-span-5">
          <PanelHeader
            title="Access Verification Flow"
            subtitle="Sequence evaluated by ResiNet-IDAM before permitting protected operations."
          />
          <div className="p-5 flex flex-col items-stretch">
            {FLOW_STEPS.map((item, idx) => (
              <React.Fragment key={item.step}>
                <div
                  className={`rounded-xl border px-4 py-3 flex items-start gap-3 ${
                    idx === FLOW_STEPS.length - 1
                      ? "border-[#142B4A] bg-[#EAF1F8]"
                      : "border-[#DCE4ED] bg-[#F5F7FA]"
                  }`}
                >
                  <span className="h-6 w-6 shrink-0 rounded-full bg-[#142B4A] text-[#FFFFFF] text-xs font-semibold flex items-center justify-center">
                    {item.step}
                  </span>
                  <div>
                    <div className="text-sm font-semibold text-[#172B43]">{item.title}</div>
                    <div className="text-xs text-[#64748B] mt-0.5">{item.note}</div>
                  </div>
                </div>
                {idx < FLOW_STEPS.length - 1 && (
                  <div className="flex justify-center py-1 text-[#64748B]">
                    <ArrowDown className="h-4 w-4" />
                  </div>
                )}
              </React.Fragment>
            ))}
          </div>
        </Panel>

        {/* Verification Factors + Final Decisions */}
        <div className="lg:col-span-7 space-y-5">
          <Panel>
            <PanelHeader
              title="What Factors Are Verified?"
              subtitle="Six checks evaluated before access is approved."
            />
            <div className="p-5 grid grid-cols-1 sm:grid-cols-2 gap-3.5">
              {VERIFICATION_FACTORS.map((factor) => {
                const Icon = factor.icon;
                return (
                  <div
                    key={factor.title}
                    className="rounded-xl border border-[#DCE4ED] bg-[#F5F7FA] p-3.5 space-y-1.5"
                  >
                    <div className="flex items-center gap-2 text-sm font-semibold text-[#142B4A]">
                      <Icon className="h-4 w-4 text-[#243F60]" />
                      {factor.title}
                    </div>
                    <div className="text-xs font-medium text-[#172B43]">{factor.question}</div>
                    <p className="text-xs text-[#64748B] leading-relaxed">{factor.detail}</p>
                  </div>
                );
              })}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="Final Access Decisions"
              subtitle="Every verification request ends in one of three clear outcomes."
            />
            <div className="p-5 space-y-3">
              <div className="rounded-xl border border-[#24845A]/30 bg-[#EBF7F1] p-3.5 flex items-center gap-3">
                <CheckCircle2 className="h-5 w-5 shrink-0 text-[#24845A]" />
                <div>
                  <span className="text-sm font-semibold text-[#1D6B49]">ALLOW</span>
                  <span className="text-sm text-[#172B43]"> — Access is granted.</span>
                </div>
              </div>

              <div className="rounded-xl border border-[#D99524]/35 bg-[#FDF6E9] p-3.5 flex items-center gap-3">
                <ShieldAlert className="h-5 w-5 shrink-0 text-[#D99524]" />
                <div>
                  <span className="text-sm font-semibold text-[#A36D12]">STEP_UP_REQUIRED</span>
                  <span className="text-sm text-[#172B43]"> — Additional verification is required.</span>
                </div>
              </div>

              <div className="rounded-xl border border-[#D9534F]/35 bg-[#FDF0F0] p-3.5 flex items-center gap-3">
                <XCircle className="h-5 w-5 shrink-0 text-[#D9534F]" />
                <div>
                  <span className="text-sm font-semibold text-[#B53935]">DENY</span>
                  <span className="text-sm text-[#172B43]"> — Access is rejected.</span>
                </div>
              </div>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
