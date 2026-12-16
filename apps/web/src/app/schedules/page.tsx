"use client";

import React, { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { CalendarClock } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

export default function SchedulesPage() {
  const { pushToast } = useUi();
  const qc = useQueryClient();
  const [projectId, setProjectId] = useState("");
  const [scheduleType, setScheduleType] = useState("daily");

  const { data: projects } = useQuery({ queryKey: ["projects"], queryFn: () => apiFetch<any[]>("/api/projects") });
  const { data: schedules } = useQuery({ queryKey: ["schedules"], queryFn: () => apiFetch<any[]>("/api/schedules") });

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/schedules", {
        method: "POST",
        body: JSON.stringify({ project_id: projectId, schedule_type: scheduleType, cron_or_interval: scheduleType }),
      }),
    onSuccess: () => {
      pushToast("Schedule created. Local scheduler runs while Unbroken backend/desktop is active.", "success");
      qc.invalidateQueries({ queryKey: ["schedules"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <CalendarClock className="h-5 w-5 text-cyan-500" /> Scheduled Scans
        </h1>
        <p className="text-xs text-slate-500">
          Configure daily, weekly, or monthly local automated scans. Note: The Unbroken desktop app or background API service must be running for local schedules to trigger.
        </p>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 flex flex-wrap gap-3 items-end">
        <select
          value={projectId}
          onChange={(e) => setProjectId(e.target.value)}
          className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
        >
          <option value="">-- Select Project --</option>
          {(projects || []).map((p) => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
        <select
          value={scheduleType}
          onChange={(e) => setScheduleType(e.target.value)}
          className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
        >
          <option value="daily">Daily</option>
          <option value="weekly">Weekly</option>
          <option value="monthly">Monthly</option>
        </select>
        <button
          onClick={() => createMut.mutate()}
          disabled={!projectId || createMut.isPending}
          className="px-4 py-2 rounded bg-cyan-600 text-white text-xs font-semibold disabled:opacity-50"
        >
          Add Schedule
        </button>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2 text-xs">
        {(schedules || []).length === 0 ? (
          <div className="text-slate-500 py-4 text-center">No scheduled scans configured.</div>
        ) : (
          (schedules || []).map((s) => (
            <div key={s.id} className="flex justify-between p-2.5 rounded border border-slate-200 dark:border-slate-800">
              <div><strong>{s.project_name}</strong> — {s.schedule_type.toUpperCase()}</div>
              <div className="text-slate-500">Next run: {s.next_run_at}</div>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
