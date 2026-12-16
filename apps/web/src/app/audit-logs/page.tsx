"use client";

import React from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "@/lib/api";

export default function AuditLogsPage() {
  const { data: logs } = useQuery({ queryKey: ["audit-logs"], queryFn: () => apiFetch<any[]>("/api/audit-logs") });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Security Audit Logs</h1>
        <p className="text-xs text-slate-500">Tamper-evident operational trail of imports, scans, triage actions, fixes, and backups.</p>
      </div>
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-x-auto">
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
              <th className="p-3">Time</th>
              <th className="p-3">Actor</th>
              <th className="p-3">Action</th>
              <th className="p-3">Resource</th>
              <th className="p-3">Details</th>
            </tr>
          </thead>
          <tbody>
            {(logs || []).map((l) => (
              <tr key={l.id} className="border-b border-slate-100 dark:border-slate-800/60">
                <td className="p-3 text-slate-500">{l.created_at}</td>
                <td className="p-3 font-medium">{l.actor}</td>
                <td className="p-3 font-mono">{l.action}</td>
                <td className="p-3">{l.resource_type}:{l.resource_id}</td>
                <td className="p-3 font-mono text-[11px] text-slate-500">{l.details_json}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
