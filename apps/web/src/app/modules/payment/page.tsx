"use client";

import React from "react";
import { useQuery } from "@tanstack/react-query";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";
import { apiFetch } from "@/lib/api";

export default function PaymentSecurityPage() {
  const { data: scans } = useQuery({ queryKey: ["scans-pay"], queryFn: () => apiFetch<any[]>("/api/scans") });
  const checklist = (scans || []).find((s) => s.summary?.artifacts?.payment_checklist)?.summary?.artifacts?.payment_checklist || [];

  return (
    <ModuleFindingsView
      title="Payment System Security"
      subtitle="Server-side amount verification, webhook HMAC validation, idempotency, card/CVV storage checks, and PCI DSS-related guidance (no live financial transactions)."
      moduleFilter="payment"
    >
      {checklist.length > 0 && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2">
          <h2 className="text-sm font-semibold">Payment Business-Logic Verification Checklist</h2>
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
