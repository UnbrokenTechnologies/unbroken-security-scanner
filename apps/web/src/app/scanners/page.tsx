"use client";

import React from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Cpu, RefreshCw } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

export default function ScannerManagerPage() {
  const { pushToast } = useUi();
  const qc = useQueryClient();

  const { data: scanners, isLoading } = useQuery({
    queryKey: ["scanners"],
    queryFn: () => apiFetch<any[]>("/api/scanners"),
  });

  const toggleMut = useMutation({
    mutationFn: ({ name, enabled }: { name: string; enabled: boolean }) =>
      apiFetch(`/api/scanners/${name}/toggle?enabled=${enabled}`, { method: "POST" }),
    onSuccess: () => {
      pushToast("Scanner configuration updated.", "success");
      qc.invalidateQueries({ queryKey: ["scanners"] });
    },
  });

  const testMut = useMutation({
    mutationFn: (name: string) => apiFetch<any>(`/api/scanners/${name}/test`, { method: "POST" }),
    onSuccess: (res) => {
      pushToast(`${res.scanner_name}: ${res.status} (${res.installed_version || "not installed"})`, res.status === "available" ? "success" : "info");
    },
  });

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Cpu className="h-5 w-5 text-cyan-500" /> Open-Source Scanner Manager
          </h1>
          <p className="text-xs text-slate-500">
            Real-time detection of installed open-source engines, versions, licenses, platform compatibility, and installation guides.
          </p>
        </div>
        <button
          onClick={() => qc.invalidateQueries({ queryKey: ["scanners"] })}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Re-check Health
        </button>
      </div>

      {isLoading ? (
        <div className="h-40 rounded-xl bg-slate-200 dark:bg-slate-800 animate-pulse" />
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {(scanners || []).map((s) => (
            <div key={s.name} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5 text-xs">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-sm font-bold">{s.display_name}</div>
                  <div className="text-[11px] text-slate-500">{s.category} • License: {s.license_name}</div>
                </div>
                <span
                  className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                    s.status === "available"
                      ? "bg-emerald-500/15 text-emerald-500 border border-emerald-500/30"
                      : "bg-slate-500/15 text-slate-400 border border-slate-600/30"
                  }`}
                >
                  {s.status}
                </span>
              </div>
              <div className="grid grid-cols-2 gap-2 text-[11px] text-slate-500">
                <div>Installed: <strong>{s.installed_version || "Not installed"}</strong></div>
                <div>Health: <strong>{s.health_status}</strong></div>
                <div>Platforms: {(s.platforms || []).join(", ")}</div>
                <div>
                  <a href={s.repository_url} target="_blank" rel="noreferrer" className="text-cyan-500 hover:underline">
                    Official Repository
                  </a>
                </div>
              </div>
              <div className="p-2 rounded bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-[11px]">
                <strong>Install Guide:</strong> {s.install_instructions}
              </div>
              <div className="flex items-center justify-between pt-1">
                <label className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={Boolean(s.enabled)}
                    onChange={(e) => toggleMut.mutate({ name: s.name, enabled: e.target.checked })}
                  />
                  <span>Enabled</span>
                </label>
                <button
                  onClick={() => testMut.mutate(s.name)}
                  className="px-2.5 py-1 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 font-medium"
                >
                  Test Scanner
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
