"use client";

import React from "react";
import { useQuery } from "@tanstack/react-query";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";
import { apiFetch } from "@/lib/api";

export default function ApiSecurityPage() {
  const { data: scans } = useQuery({
    queryKey: ["scans-for-api"],
    queryFn: () => apiFetch<any[]>("/api/scans"),
  });

  const latestInventory: any[] = [];
  for (const s of scans || []) {
    const inv = s.summary?.artifacts?.api_inventory;
    if (Array.isArray(inv) && inv.length > 0) {
      latestInventory.push(...inv);
      break;
    }
  }

  return (
    <ModuleFindingsView
      title="API Security (REST & GraphQL)"
      subtitle="OpenAPI/Swagger, Postman collection, GraphQL, JWT, BOLA/BFLA, and OWASP API Security Top 10 checks."
      moduleFilter="api"
    >
      {latestInventory.length > 0 && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 overflow-x-auto">
          <h2 className="text-sm font-semibold mb-3">Latest Discovered API Endpoint Inventory ({latestInventory.length})</h2>
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                <th className="py-2 pr-3">Method</th>
                <th className="py-2 pr-3">Endpoint</th>
                <th className="py-2 pr-3">Auth</th>
                <th className="py-2 pr-3">Expected Permission</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2">Remediation</th>
              </tr>
            </thead>
            <tbody>
              {latestInventory.slice(0, 50).map((ep, i) => (
                <tr key={i} className="border-b border-slate-100 dark:border-slate-800/60">
                  <td className="py-2 pr-3 font-mono font-bold">{ep.method}</td>
                  <td className="py-2 pr-3 font-mono">{ep.endpoint}</td>
                  <td className="py-2 pr-3">{String(ep.auth_required)}</td>
                  <td className="py-2 pr-3">{ep.expected_permission}</td>
                  <td className="py-2 pr-3 uppercase font-semibold">{ep.severity}</td>
                  <td className="py-2 text-slate-500">{ep.remediation}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </ModuleFindingsView>
  );
}
