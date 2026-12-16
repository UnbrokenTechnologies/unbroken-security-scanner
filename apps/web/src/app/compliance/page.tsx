"use client";

import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2 } from "lucide-react";
import { apiFetch } from "@/lib/api";

export default function ComplianceCenterPage() {
  const [projectId, setProjectId] = useState("");
  const { data: projects } = useQuery({ queryKey: ["projects"], queryFn: () => apiFetch<any[]>("/api/projects") });
  const { data: frameworks, isLoading } = useQuery({
    queryKey: ["compliance", projectId],
    queryFn: () => apiFetch<any[]>(`/api/compliance/frameworks${projectId ? `?project_id=${projectId}` : ""}`),
  });

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <CheckCircle2 className="h-5 w-5 text-cyan-500" /> OWASP & Compliance Center
          </h1>
          <p className="text-xs text-slate-500">
            OWASP Top 10, API Top 10, ASVS (L1/L2/L3), MASVS, PCI DSS-related, ISO 27001-related, and SOC 2-related control mappings. Automated scans never constitute official certification.
          </p>
        </div>
        <select
          value={projectId}
          onChange={(e) => setProjectId(e.target.value)}
          className="px-3 py-1.5 text-xs rounded bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700"
        >
          <option value="">All Frameworks (Baseline)</option>
          {(projects || []).map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
      </div>

      {isLoading ? (
        <div className="h-40 rounded-xl bg-slate-200 dark:bg-slate-800 animate-pulse" />
      ) : (
        <div className="space-y-4">
          {(frameworks || []).map((fw) => (
            <div key={fw.id} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
              <div>
                <div className="text-sm font-bold">{fw.name} ({fw.version})</div>
                <div className="text-xs text-slate-500">{fw.description}</div>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                      <th className="py-2 pr-3">Code</th>
                      <th className="py-2 pr-3">Level</th>
                      <th className="py-2 pr-3">Control</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2">Evidence</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(fw.controls || []).map((c: any) => (
                      <tr key={c.id} className="border-b border-slate-100 dark:border-slate-800/60">
                        <td className="py-2 pr-3 font-mono font-semibold">{c.control_code}</td>
                        <td className="py-2 pr-3">{c.level}</td>
                        <td className="py-2 pr-3">{c.title}</td>
                        <td className={`py-2 pr-3 uppercase font-semibold ${c.assessment_status === "failed" ? "text-red-500" : "text-amber-500"}`}>
                          {c.assessment_status || "not_tested"}
                        </td>
                        <td className="py-2 text-slate-500">{c.evidence_summary || c.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
