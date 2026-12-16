"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { useQuery, useMutation } from "@tanstack/react-query";
import { PlayCircle, ShieldCheck } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

const ALL_MODULES = [
  { id: "secrets", label: "Secret Detection" },
  { id: "source_code", label: "Source Code (SAST)" },
  { id: "dependencies", label: "Dependencies & SBOM" },
  { id: "configuration", label: "Configuration" },
  { id: "infrastructure", label: "Infrastructure & Docker" },
  { id: "database", label: "Database Security" },
  { id: "supabase", label: "Supabase Security" },
  { id: "api", label: "API Security (OpenAPI/GraphQL)" },
  { id: "web_passive", label: "Website Passive Headers/CORS" },
  { id: "auth", label: "Authentication & AuthZ" },
  { id: "mobile", label: "Mobile (APK & Flutter)" },
  { id: "windows", label: "Windows Binary Static" },
  { id: "payment", label: "Payment Security" },
  { id: "erp", label: "Retail ERP Business Logic" },
];

export default function NewScanPage() {
  const router = useRouter();
  const { pushToast } = useUi();

  const [projectId, setProjectId] = useState("");
  const [mode, setMode] = useState("quick");
  const [offline, setOffline] = useState(false);
  const [modules, setModules] = useState<string[]>(["secrets", "dependencies", "source_code", "configuration", "web_passive"]);
  const [baselineScanId, setBaselineScanId] = useState("");
  const [targetUrl, setTargetUrl] = useState("");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [authToken, setAuthToken] = useState("");
  const [timeoutSec, setTimeoutSec] = useState(300);
  const [authNote, setAuthNote] = useState("Authorized security assessment by project owner");

  const { data: projects } = useQuery({
    queryKey: ["projects"],
    queryFn: () => apiFetch<any[]>("/api/projects"),
  });

  const { data: prevScans } = useQuery({
    queryKey: ["scans", projectId],
    queryFn: () => apiFetch<any[]>(`/api/scans${projectId ? `?project_id=${projectId}` : ""}`),
  });

  const startMut = useMutation({
    mutationFn: () => {
      if (!projectId) throw new Error("Select a project first.");
      return apiFetch<{ scan_id: string }>("/api/scans", {
        method: "POST",
        body: JSON.stringify({
          project_id: projectId,
          mode,
          offline: offline || mode === "offline",
          modules,
          baseline_scan_id: mode === "regression" && baselineScanId ? baselineScanId : null,
          target_url: targetUrl || null,
          allow_private: allowPrivate,
          timeout_seconds: timeoutSec,
          authorization_note: authNote,
          auth_headers: authToken ? { Authorization: authToken } : null,
        }),
      });
    },
    onSuccess: (res) => {
      pushToast(`Scan ${res.scan_id} started.`, "success");
      router.push(`/scans/live?scanId=${res.scan_id}`);
    },
    onError: (err: Error) => pushToast(err.message, "error"),
  });

  const handleModeChange = (nextMode: string) => {
    setMode(nextMode);
    if (nextMode === "quick") {
      setModules(["secrets", "dependencies", "source_code", "configuration", "web_passive"]);
      setOffline(false);
    } else if (nextMode === "full") {
      setModules(ALL_MODULES.map((m) => m.id));
    } else if (nextMode === "offline") {
      setOffline(true);
      setModules(["secrets", "dependencies", "source_code", "configuration", "infrastructure", "database", "supabase", "mobile", "windows"]);
    }
  };

  const toggleMod = (id: string) => {
    setModules((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">New Security Scan</h1>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Configure scan mode, target authorization, offline database mode, and security testing modules.
        </p>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          startMut.mutate();
        }}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-5"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">Target Project *</label>
            <select
              required
              value={projectId}
              onChange={(e) => setProjectId(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            >
              <option value="">-- Select Imported Project --</option>
              {(projects || []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name} ({p.source_type})
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Scan Mode *</label>
            <select
              value={mode}
              onChange={(e) => handleModeChange(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            >
              <option value="quick">Quick Security Scan</option>
              <option value="full">Full Security Scan</option>
              <option value="custom">Custom Scan</option>
              <option value="offline">Offline Local Scan (Cached DB)</option>
              <option value="authenticated">Authenticated Role Scan</option>
              <option value="regression">Regression Scan (Compare Baseline)</option>
            </select>
          </div>
        </div>

        {mode === "regression" && (
          <div>
            <label className="block text-xs font-medium mb-1">Baseline Scan to Compare</label>
            <select
              value={baselineScanId}
              onChange={(e) => setBaselineScanId(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            >
              <option value="">-- Select Previous Scan --</option>
              {(prevScans || []).map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} ({s.mode} • {s.status} • {s.created_at})
                </option>
              ))}
            </select>
          </div>
        )}

        <div>
          <div className="text-xs font-semibold mb-2">Security Modules</div>
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
            {ALL_MODULES.map((m) => (
              <label
                key={m.id}
                className="flex items-center gap-2 p-2 rounded-md border border-slate-200 dark:border-slate-800 text-xs cursor-pointer"
              >
                <input type="checkbox" checked={modules.includes(m.id)} onChange={() => toggleMod(m.id)} />
                <span>{m.label}</span>
              </label>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">Optional Web/API URL (Passive Checks)</label>
            <input
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="http://127.0.0.1:3000"
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Scanner Timeout (seconds)</label>
            <input
              type="number"
              min={30}
              max={3600}
              value={timeoutSec}
              onChange={(e) => setTimeoutSec(Number(e.target.value))}
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          </div>
        </div>

        {mode === "authenticated" && (
          <div>
            <label className="block text-xs font-medium mb-1">Authorized Test Account Authorization Header (Bearer Token)</label>
            <input
              type="password"
              value={authToken}
              onChange={(e) => setAuthToken(e.target.value)}
              placeholder="Bearer eyJ..."
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          </div>
        )}

        <div className="space-y-2 text-xs">
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={offline} onChange={(e) => setOffline(e.target.checked)} />
            <span>Offline Mode (Use local cached vulnerability database only)</span>
          </label>
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={allowPrivate} onChange={(e) => setAllowPrivate(e.target.checked)} />
            <span>Authorize localhost / private network targets for passive HTTP checks</span>
          </label>
        </div>

        <div>
          <label className="block text-xs font-medium mb-1">Authorization Scope Note</label>
          <input
            value={authNote}
            onChange={(e) => setAuthNote(e.target.value)}
            className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
          />
        </div>

        <button
          type="submit"
          disabled={startMut.isPending}
          className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
        >
          <PlayCircle className="h-4 w-4" />
          {startMut.isPending ? "Launching Scan..." : "Launch Security Scan"}
        </button>
      </form>
    </div>
  );
}
