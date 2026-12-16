"use client";

import React, { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";
import { API_BASE, apiFetch } from "@/lib/api";

export default function DependencySecurityPage() {
  const [selectedProj, setSelectedProj] = useState("");
  const { data: projects } = useQuery({ queryKey: ["projects"], queryFn: () => apiFetch<any[]>("/api/projects") });

  return (
    <ModuleFindingsView
      title="Dependency Security & SBOM (SCA)"
      subtitle="Trivy, OSV-Scanner, OWASP Dependency-Check, npm audit, pip-audit, Built-in Offline/Online SCA, and CycloneDX/SPDX SBOM exports."
      categoryFilter="dependency"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex flex-wrap items-center gap-3">
        <select
          value={selectedProj}
          onChange={(e) => setSelectedProj(e.target.value)}
          className="px-3 py-1.5 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
        >
          <option value="">-- Select Project for SBOM --</option>
          {(projects || []).map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
        {selectedProj && (
          <>
            <a
              href={`${API_BASE}/api/projects/${selectedProj}/sbom?fmt=cyclonedx`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-600 text-white text-xs font-semibold"
            >
              <Download className="h-3.5 w-3.5" /> CycloneDX 1.5 JSON
            </a>
            <a
              href={`${API_BASE}/api/projects/${selectedProj}/sbom?fmt=spdx`}
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-semibold"
            >
              <Download className="h-3.5 w-3.5" /> SPDX 2.3 JSON
            </a>
          </>
        )}
      </div>
    </ModuleFindingsView>
  );
}
