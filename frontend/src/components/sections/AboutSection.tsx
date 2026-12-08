"use client";

import React, { useEffect, useState } from "react";
import { apiRequest } from "@/lib/api";
import { AboutResponse } from "@/lib/types";
import {
  Panel,
  PanelHeader,
  SectionIntro,
  StatusBadge,
} from "@/components/ui/Primitives";

export default function AboutSection() {
  const [about, setAbout] = useState<AboutResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<AboutResponse>("/api/system/about")
      .then(setAbout)
      .catch((err) =>
        setError(err instanceof Error ? err.message : "Failed to load project specification.")
      );
  }, []);

  if (error) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-xs text-rose-300">
        {error}
      </div>
    );
  }

  if (!about) {
    return <div className="text-xs text-slate-400">Loading project specification...</div>;
  }

  return (
    <div className="space-y-6">
      <SectionIntro
        eyebrow={`${about.acronym_meaning.ResiNet} · ${about.acronym_meaning.IDAM}`}
        title={about.project_title}
        description={about.overview}
      />

      {/* Problem & Proposed System + 4 Core Objectives */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <Panel className="xl:col-span-5">
          <PanelHeader title="Problem Statement &amp; Proposed System" />
          <div className="p-5 space-y-4 text-xs leading-relaxed text-slate-300">
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-blue-400 mb-1">
                Problem Statement
              </div>
              <p>{about.problem_statement}</p>
            </div>
            <div className="pt-3 border-t border-slate-800/80">
              <div className="text-[11px] font-semibold uppercase tracking-wider text-teal-400 mb-1">
                Proposed System
              </div>
              <p>{about.proposed_system}</p>
            </div>
          </div>
        </Panel>

        <Panel className="xl:col-span-7">
          <PanelHeader
            title="Four Core Project Objectives"
            subtitle="Every subsystem, algorithm, and dashboard module maps directly to these objectives."
          />
          <div className="p-5 grid grid-cols-1 sm:grid-cols-2 gap-3.5">
            {about.objectives.map((obj, idx) => (
              <div
                key={idx}
                className="rounded-xl border border-slate-800 bg-[#0b101b] p-4 flex flex-col gap-2"
              >
                <StatusBadge label={`Objective 0${idx + 1}`} variant={idx % 2 === 0 ? "blue" : "teal"} />
                <p className="text-xs text-slate-300 leading-relaxed">{obj}</p>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* System Architecture SVG Diagram + Layers */}
      <Panel>
        <PanelHeader
          title="End-to-End System Architecture"
          subtitle="Decoupled Next.js presentation tier, FastAPI security & analytical engine, PyTorch/Scikit-Learn models, and MySQL persistence."
        />
        <div className="p-5 space-y-5">
          <div className="rounded-xl border border-slate-800 bg-[#090d16] p-4 overflow-x-auto">
            <svg viewBox="0 0 880 150" className="w-full min-w-[680px] h-36">
              {[
                { x: 14, title: "Presentation Layer", sub: "Next.js · React · TS", stroke: "#3b82f6" },
                { x: 234, title: "FastAPI Control Plane", sub: "JWT · RBAC · Zero-Trust", stroke: "#14b8a6" },
                { x: 454, title: "Adaptive ML / DL", sub: "ResNet · Autoencoder · RF", stroke: "#3b82f6" },
                { x: 674, title: "MySQL resinet_db", sub: "12 Relational Tables", stroke: "#10b981" },
              ].map((box, i) => (
                <g key={box.title}>
                  <rect
                    x={box.x}
                    y="28"
                    width="190"
                    height="92"
                    rx="10"
                    fill="#0f1624"
                    stroke={box.stroke}
                    strokeOpacity="0.55"
                    strokeWidth="1.5"
                  />
                  <text
                    x={box.x + 95}
                    y="68"
                    textAnchor="middle"
                    fill="#f8fafc"
                    fontSize="12"
                    fontWeight="600"
                  >
                    {box.title}
                  </text>
                  <text
                    x={box.x + 95}
                    y="90"
                    textAnchor="middle"
                    fill="#94a3b8"
                    fontSize="10.5"
                    fontFamily="monospace"
                  >
                    {box.sub}
                  </text>
                  {i < 3 && (
                    <line
                      x1={box.x + 190}
                      y1="74"
                      x2={box.x + 220}
                      y2="74"
                      stroke="#64748b"
                      strokeWidth="1.5"
                      strokeDasharray="3 3"
                    />
                  )}
                </g>
              ))}
            </svg>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
            {about.architecture_layers.map((layer) => (
              <div key={layer.layer} className="rounded-xl border border-slate-800 bg-[#0b101b] p-4">
                <div className="text-xs font-semibold text-blue-300">{layer.layer}</div>
                <div className="text-xs text-slate-400 mt-1 leading-relaxed">{layer.responsibility}</div>
              </div>
            ))}
          </div>
        </div>
      </Panel>

      {/* Methodology & Framework Pillars */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Panel>
          <PanelHeader title="Working Methodology" />
          <div className="p-5 space-y-3">
            {about.methodology.map((m) => (
              <div key={m.step} className="rounded-xl border border-slate-800 bg-[#0b101b] p-3.5">
                <div className="text-xs font-semibold text-teal-300">{m.step}</div>
                <div className="text-xs text-slate-400 mt-1 leading-relaxed">{m.detail}</div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel>
          <PanelHeader title="Role of Core Framework Pillars" />
          <div className="p-5 space-y-3">
            {Object.entries(about.roles_of_pillars).map(([pillar, desc]) => (
              <div key={pillar} className="rounded-xl border border-slate-800 bg-[#0b101b] p-3.5">
                <div className="text-xs font-semibold text-blue-300">{pillar}</div>
                <div className="text-xs text-slate-400 mt-1 leading-relaxed">{desc}</div>
              </div>
            ))}
          </div>
        </Panel>
      </div>

      {/* Technology Stack & Scientific Scope */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <Panel>
          <PanelHeader title="Technology Stack" />
          <div className="p-5 space-y-3">
            {Object.entries(about.technology_stack).map(([cat, items]) => (
              <div key={cat} className="rounded-lg border border-slate-800 bg-[#0b101b] p-3">
                <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  {cat}
                </div>
                <div className="mt-1.5 flex flex-wrap gap-1.5">
                  {items.map((item) => (
                    <StatusBadge key={item} label={item} variant="slate" />
                  ))}
                </div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel>
          <PanelHeader
            title="Datasets &amp; Scientific Limitations"
            subtitle="Transparent experimental boundaries and dataset scope disclosures."
          />
          <div className="p-5">
            <ul className="space-y-2.5 text-xs text-slate-300">
              {about.dataset_scope_and_limitations.map((lim, i) => (
                <li
                  key={i}
                  className="rounded-lg border border-amber-500/20 bg-amber-500/5 px-3.5 py-2.5 leading-relaxed"
                >
                  {lim}
                </li>
              ))}
            </ul>
          </div>
        </Panel>
      </div>
    </div>
  );
}
