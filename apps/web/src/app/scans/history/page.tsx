"use client";

import React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "@/lib/api";

export default function ScanHistoryPage() {
  const { data: scans, isLoading } = useQuery({
    queryKey: ["scans-history"],
    queryFn: () => apiFetch<any[]>("/api/scans"),
  });

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Scan History & Regression Timeline</h1>
          <p className="text-xs text-slate-500">Inspect historical scans, coverage, release gate outcomes, and regression diffs.</p>
        </div>
        <Link href="/scans/new" className="px-3 py-1.5 rounded-md bg-cyan-600 text-white text-xs font-semibold">
          New Scan
        </Link>
      </div>

      {isLoading ? (
        <div className="h-32 rounded-xl bg-slate-200 dark:bg-slate-800 animate-pulse" />
      ) : (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                <th className="p-3">Scan ID</th>
                <th className="p-3">Project</th>
                <th className="p-3">Mode</th>
                <th className="p-3">Status</th>
                <th className="p-3">Findings</th>
                <th className="p-3">Score</th>
                <th className="p-3">Coverage</th>
                <th className="p-3">Release Gate</th>
                <th className="p-3">Created</th>
              </tr>
            </thead>
            <tbody>
              {(scans || []).map((s) => (
                <tr key={s.id} className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="p-3 font-mono">
                    <Link href={`/scans/live?scanId=${s.id}`} className="text-cyan-500 hover:underline">
                      {s.id}
                    </Link>
                  </td>
                  <td className="p-3 font-semibold">{s.project_name}</td>
                  <td className="p-3 uppercase">{s.mode}</td>
                  <td className="p-3 uppercase">{s.status}</td>
                  <td className="p-3">{s.summary?.total_findings ?? 0}</td>
                  <td className="p-3 font-bold">{s.assessment_score ?? "Provisional"}</td>
                  <td className="p-3">{s.scan_coverage ?? 0}%</td>
                  <td className="p-3 uppercase">{s.release_gate_status || "-"}</td>
                  <td className="p-3 text-slate-500">{s.created_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
