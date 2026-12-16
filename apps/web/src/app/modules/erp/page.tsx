"use client";

import React from "react";
import { useQuery } from "@tanstack/react-query";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";
import { apiFetch } from "@/lib/api";

export default function ErpSecurityPage() {
  const { data: scans } = useQuery({ queryKey: ["scans-erp"], queryFn: () => apiFetch<any[]>("/api/scans") });
  const checklist = (scans || []).find((s) => s.summary?.artifacts?.erp_checklist)?.summary?.artifacts?.erp_checklist || [];

  return (
    <ModuleFindingsView
      title="Retail ERP Security Module"
      subtitle="Multi-store/warehouse isolation, stock adjustments, refunds, discounts, employee RBAC, salary confidentiality, and offline POS integrity."
      moduleFilter="erp"
    >
      {checklist.length > 0 && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2">
          <h2 className="text-sm font-semibold">Retail ERP Controls Requiring Manual / Authenticated Verification</h2>
          {checklist.map((c: any) => (
            <div key={c.control_id} className="flex items-center justify-between text-xs p-2 rounded border border-slate-200 dark:border-slate-800">
              <span><strong>{c.control_id}:</strong> {c.title}</span>
              <span className="uppercase text-amber-500 font-semibold">{c.status}</span>
            </div>
          ))}
        </div>
      )}
    </ModuleFindingsView>
  );
}
