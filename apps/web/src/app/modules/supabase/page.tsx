"use client";

import React, { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

export default function SupabaseSecurityPage() {
  const { pushToast } = useUi();
  const qc = useQueryClient();
  const [advisorText, setAdvisorText] = useState("");
  const [projectId, setProjectId] = useState("");
  const [scanId, setScanId] = useState("");

  const { data: projects } = useQuery({ queryKey: ["projects"], queryFn: () => apiFetch<any[]>("/api/projects") });
  const { data: scans } = useQuery({ queryKey: ["scans-supa"], queryFn: () => apiFetch<any[]>("/api/scans") });

  const supaArtifact = (scans || []).find((s) => s.summary?.artifacts?.supabase)?.summary?.artifacts?.supabase;

  const importMut = useMutation({
    mutationFn: () => {
      const parsed = JSON.parse(advisorText);
      return apiFetch("/api/supabase/import-advisor", {
        method: "POST",
        body: JSON.stringify({ project_id: projectId, scan_id: scanId, findings_json: parsed }),
      });
    },
    onSuccess: (res: any) => {
      pushToast(`Imported ${res.imported} Supabase Security Advisor findings.`, "success");
      setAdvisorText("");
      qc.invalidateQueries({ queryKey: ["vulns"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  return (
    <ModuleFindingsView
      title="Supabase Security Audit"
      subtitle="RLS policy enforcement, SECURITY DEFINER search_path, anon/authenticated permissions, storage buckets, Edge Function JWTs, and Advisor import."
      moduleFilter="supabase"
    >
      {/* Permission Matrix */}
      {supaArtifact?.tables?.length > 0 && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3 overflow-x-auto">
          <h2 className="text-sm font-semibold">Discovered Tables & Role Permission Matrix</h2>
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                <th className="py-2 pr-3">Table</th>
                <th className="py-2 pr-3">Migration File</th>
                <th className="py-2 pr-3">RLS Enabled</th>
                <th className="py-2">Policies</th>
              </tr>
            </thead>
            <tbody>
              {supaArtifact.tables.map((t: any, i: number) => (
                <tr key={i} className="border-b border-slate-100 dark:border-slate-800/60">
                  <td className="py-2 pr-3 font-mono font-semibold">{t.table}</td>
                  <td className="py-2 pr-3">{t.file}</td>
                  <td className={`py-2 pr-3 font-bold ${t.rls_enabled ? "text-emerald-500" : "text-red-500"}`}>
                    {t.rls_enabled ? "ENABLED" : "MISSING"}
                  </td>
                  <td className="py-2">{(t.policies || []).join(", ") || "None"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Manual Supabase Security Advisor JSON Import */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
        <h2 className="text-sm font-semibold">Import Supabase Security Advisor JSON</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <select
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
            className="px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
          >
            <option value="">-- Select Project --</option>
            {(projects || []).map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
          <select
            value={scanId}
            onChange={(e) => setScanId(e.target.value)}
            className="px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
          >
            <option value="">-- Select Scan --</option>
            {(scans || []).map((s) => (
              <option key={s.id} value={s.id}>{s.id} ({s.project_name})</option>
            ))}
          </select>
        </div>
        <textarea
          rows={3}
          value={advisorText}
          onChange={(e) => setAdvisorText(e.target.value)}
          placeholder='Paste JSON array or {"lints": [...]} exported from Supabase Security Advisor...'
          className="w-full p-2.5 text-xs font-mono rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
        />
        <button
          onClick={() => importMut.mutate()}
          disabled={!projectId || !scanId || !advisorText || importMut.isPending}
          className="px-3 py-1.5 rounded-md bg-cyan-600 text-white text-xs font-semibold disabled:opacity-50"
        >
          Import Advisor Findings
        </button>
      </div>
    </ModuleFindingsView>
  );
}
