"use client";

import React, { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Download, FileSpreadsheet } from "lucide-react";
import { API_BASE, apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

const FORMATS = [
  { id: "pdf", label: "PDF Executive & Technical Audit" },
  { id: "xlsx", label: "Excel Workbook (.xlsx)" },
  { id: "csv", label: "CSV Findings Export" },
  { id: "html", label: "Standalone HTML Report" },
  { id: "json", label: "Structured JSON Report" },
  { id: "sarif", label: "SARIF 2.1.0 (GitHub Code Scanning)" },
  { id: "cyclonedx", label: "CycloneDX 1.5 SBOM" },
  { id: "spdx", label: "SPDX 2.3 SBOM" },
];

export default function ReportsPage() {
  const { pushToast } = useUi();
  const qc = useQueryClient();
  const [projectId, setProjectId] = useState("");
  const [scanId, setScanId] = useState("");
  const [format, setFormat] = useState("pdf");

  const { data: projects } = useQuery({ queryKey: ["projects"], queryFn: () => apiFetch<any[]>("/api/projects") });
  const { data: scans } = useQuery({
    queryKey: ["scans-rep", projectId],
    queryFn: () => apiFetch<any[]>(`/api/scans${projectId ? `?project_id=${projectId}` : ""}`),
  });
  const { data: reports } = useQuery({ queryKey: ["reports"], queryFn: () => apiFetch<any[]>("/api/reports") });

  const genMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify({ project_id: projectId, scan_id: scanId, format }),
      }),
    onSuccess: (res: any) => {
      pushToast(`Generated ${res.format.toUpperCase()} report.`, "success");
      qc.invalidateQueries({ queryKey: ["reports"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <FileSpreadsheet className="h-5 w-5 text-cyan-500" /> Security Audit Reports
        </h1>
        <p className="text-xs text-slate-500">
          Generate branded audit reports with executive summary, scores, coverage, untested controls, limitations, and SBOMs.
        </p>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
        <div>
          <label className="block text-xs font-medium mb-1">Project</label>
          <select
            value={projectId}
            onChange={(e) => setProjectId(e.target.value)}
            className="w-full px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
          >
            <option value="">-- Select Project --</option>
            {(projects || []).map((p) => (
              <option key={p.id} value={p.id}>{p.name}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Scan</label>
          <select
            value={scanId}
            onChange={(e) => setScanId(e.target.value)}
            className="w-full px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
          >
            <option value="">-- Select Scan --</option>
            {(scans || []).map((s) => (
              <option key={s.id} value={s.id}>{s.id} ({s.mode})</option>
            ))}
          </select>
        </div>
        <div>
          <label className="block text-xs font-medium mb-1">Export Format</label>
          <select
            value={format}
            onChange={(e) => setFormat(e.target.value)}
            className="w-full px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
          >
            {FORMATS.map((f) => (
              <option key={f.id} value={f.id}>{f.label}</option>
            ))}
          </select>
        </div>
        <button
          onClick={() => genMut.mutate()}
          disabled={!projectId || !scanId || genMut.isPending}
          className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
        >
          {genMut.isPending ? "Generating..." : "Generate Report"}
        </button>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 overflow-x-auto">
        <h2 className="text-sm font-semibold mb-3">Generated Reports ({reports?.length || 0})</h2>
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
              <th className="py-2 pr-3">Project</th>
              <th className="py-2 pr-3">Format</th>
              <th className="py-2 pr-3">Size</th>
              <th className="py-2 pr-3">SHA-256</th>
              <th className="py-2 pr-3">Generated</th>
              <th className="py-2">Download</th>
            </tr>
          </thead>
          <tbody>
            {(reports || []).map((r) => (
              <tr key={r.id} className="border-b border-slate-100 dark:border-slate-800/60">
                <td className="py-2 pr-3 font-semibold">{r.project_name}</td>
                <td className="py-2 pr-3 uppercase font-bold">{r.format}</td>
                <td className="py-2 pr-3">{(r.file_size / 1024).toFixed(1)} KB</td>
                <td className="py-2 pr-3 font-mono text-[10px]">{r.sha256_hash.slice(0, 16)}...</td>
                <td className="py-2 pr-3 text-slate-500">{r.created_at}</td>
                <td className="py-2">
                  <a
                    href={`${API_BASE}/api/reports/${r.id}/download`}
                    className="inline-flex items-center gap-1 text-cyan-500 hover:underline font-semibold"
                  >
                    <Download className="h-3.5 w-3.5" /> Download
                  </a>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
