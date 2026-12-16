"use client";

import React from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Bell, Check } from "lucide-react";
import { apiFetch, severityBadgeClass } from "@/lib/api";

export default function NotificationsPage() {
  const qc = useQueryClient();
  const { data: notifs } = useQuery({ queryKey: ["notifications"], queryFn: () => apiFetch<any[]>("/api/notifications") });

  const readMut = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/notifications/${id}/read`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["notifications"] }),
  });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Bell className="h-5 w-5 text-cyan-500" /> Notifications
        </h1>
        <p className="text-xs text-slate-500">Scan completion, failure, critical vulnerability, and deadline alerts.</p>
      </div>
      <div className="space-y-2">
        {(notifs || []).length === 0 ? (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center text-xs text-slate-500">
            No notifications yet.
          </div>
        ) : (
          (notifs || []).map((n) => (
            <div key={n.id} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3 text-xs">
              <div>
                <div className="flex items-center gap-2">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${severityBadgeClass(n.severity)}`}>{n.severity}</span>
                  <span className="font-semibold">{n.title}</span>
                </div>
                <div className="text-slate-500 mt-1">{n.message}</div>
              </div>
              {!n.is_read && (
                <button onClick={() => readMut.mutate(n.id)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-slate-300 dark:border-slate-700">
                  <Check className="h-3.5 w-3.5" /> Mark Read
                </button>
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}
