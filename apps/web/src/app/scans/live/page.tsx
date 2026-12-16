"use client";

import React, { Suspense, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, CheckCircle2, StopCircle, XCircle } from "lucide-react";
import { apiFetch, wsBaseUrl } from "@/lib/api";
import { useUi } from "@/components/Providers";

function LiveScanInner() {
  const sp = useSearchParams();
  const scanId = sp.get("scanId") || "";
  const { pushToast } = useUi();
  const [liveEvents, setLiveEvents] = useState<any[]>([]);

  const { data: scansList } = useQuery({
    queryKey: ["scans-list-live"],
    queryFn: () => apiFetch<any[]>("/api/scans"),
  });

  const activeScanId = scanId || scansList?.[0]?.id || "";

  const { data: scan, refetch } = useQuery({
    queryKey: ["scan-detail", activeScanId],
    queryFn: () => apiFetch<any>(`/api/scans/${activeScanId}`),
    enabled: Boolean(activeScanId),
    refetchInterval: (q) => (q.state.data?.status === "running" || q.state.data?.status === "queued" ? 2000 : false),
  });

  useEffect(() => {
    if (!activeScanId) return;
    const ws = new WebSocket(`${wsBaseUrl()}/ws/scans/${activeScanId}`);
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === "scan_event") {
          setLiveEvents((prev) => [...prev, msg]);
        } else if (msg.type === "scan_finished" || msg.type === "progress") {
          refetch();
        }
      } catch {
        // ignore
      }
    };
    return () => ws.close();
  }, [activeScanId, refetch]);

  const handleCancel = async () => {
    if (!activeScanId) return;
    try {
      await apiFetch(`/api/scans/${activeScanId}/cancel`, { method: "POST" });
      pushToast("Scan cancellation requested.", "info");
      refetch();
    } catch (e: any) {
      pushToast(e.message, "error");
    }
  };

  if (!activeScanId) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-xs text-slate-500">
        No scans found. <Link href="/scans/new" className="text-cyan-500 underline">Start a new scan</Link>.
      </div>
    );
  }

  const score = scan?.security_score;
  const events = [...(scan?.events || []), ...liveEvents].slice(-100);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
            <Activity className="h-5 w-5 text-cyan-500" />
            Live Scan Monitor — {scan?.project_name || activeScanId}
          </h1>
          <p className="text-xs text-slate-500">
            Scan ID: {activeScanId} • Mode: {scan?.mode} • Status: <strong className="uppercase text-cyan-500">{scan?.status}</strong>
          </p>
        </div>
        <div className="flex gap-2">
          {(scan?.status === "running" || scan?.status === "queued") && (
            <button
              onClick={handleCancel}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-red-600 hover:bg-red-500 text-white text-xs font-semibold"
            >
              <StopCircle className="h-4 w-4" /> Cancel Scan
            </button>
          )}
          <Link
            href={`/vulnerabilities`}
            className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-semibold"
          >
            View Findings
          </Link>
        </div>
      </div>

      {/* Progress Bar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2">
        <div className="flex justify-between text-xs font-medium">
          <span>Stage: {scan?.current_stage || "queued"}</span>
          <span>{scan?.progress_percent ?? 0}%</span>
        </div>
        <div className="w-full h-2.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
          <div
            className="h-full bg-cyan-500 transition-all duration-300"
            style={{ width: `${scan?.progress_percent ?? 0}%` }}
          />
        </div>
      </div>

      {/* Security Score & Release Gate */}
      {score && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-500">Assessment Score</div>
            <div className="text-2xl font-bold text-cyan-500 mt-1">
              {score.assessment_score !== null ? score.assessment_score : "Insufficient Evidence"}
            </div>
            <div className="text-[11px] text-slate-500 mt-1">
              {score.is_provisional ? "Provisional score" : "Full evidence threshold met"}
            </div>
          </div>
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-500">Scan Coverage</div>
            <div className="text-2xl font-bold mt-1">{score.scan_coverage}%</div>
            <div className="text-[11px] text-slate-500 mt-1">Confidence: {score.evidence_confidence}%</div>
          </div>
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-500">Remediation Progress</div>
            <div className="text-2xl font-bold mt-1">{score.remediation_progress}%</div>
          </div>
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
            <div className="text-xs text-slate-500">Production Release Gate</div>
            <div className="text-sm font-bold uppercase mt-1.5 flex items-center gap-1.5">
              {score.release_gate_status === "pass" ? (
                <><CheckCircle2 className="h-4 w-4 text-emerald-500" /> PASS</>
              ) : (
                <><XCircle className="h-4 w-4 text-red-500" /> {score.release_gate_status}</>
              )}
            </div>
            {score.release_gate_reasons?.length > 0 && (
              <div className="text-[11px] text-red-400 mt-1">{score.release_gate_reasons[0]}</div>
            )}
          </div>
        </div>
      )}

      {/* Scanner Jobs Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
        <h2 className="text-sm font-semibold mb-3">Scanner Execution Breakdown</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-left text-slate-500">
                <th className="py-2 pr-3">Scanner</th>
                <th className="py-2 pr-3">Module</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Passed</th>
                <th className="py-2 pr-3">Failed</th>
                <th className="py-2 pr-3">Untested</th>
                <th className="py-2">Notes</th>
              </tr>
            </thead>
            <tbody>
              {(scan?.jobs || []).map((j: any) => (
                <tr key={j.id} className="border-b border-slate-100 dark:border-slate-800/60">
                  <td className="py-2 pr-3 font-medium">{j.scanner_name}</td>
                  <td className="py-2 pr-3">{j.module_name}</td>
                  <td className="py-2 pr-3 uppercase font-semibold">{j.status}</td>
                  <td className="py-2 pr-3 text-emerald-500">{j.checks_passed}</td>
                  <td className="py-2 pr-3 text-red-500">{j.checks_failed}</td>
                  <td className="py-2 pr-3 text-amber-500">{j.checks_untested}</td>
                  <td className="py-2 text-slate-500">{j.error_message || "-"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Events Console */}
      <div className="bg-slate-950 text-slate-200 border border-slate-800 rounded-xl p-4 font-mono text-[11px] max-h-72 overflow-y-auto space-y-1">
        <div className="text-cyan-400 font-semibold mb-2">Execution Event Log</div>
        {events.map((ev: any, idx: number) => (
          <div key={idx}>
            <span className="text-slate-500">[{ev.stage}]</span>{" "}
            <span className={ev.level === "error" ? "text-red-400" : ev.level === "warning" ? "text-amber-400" : "text-slate-200"}>
              {ev.message}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function LiveScanPage() {
  return (
    <Suspense fallback={<div className="text-xs text-slate-500">Loading scan monitor...</div>}>
      <LiveScanInner />
    </Suspense>
  );
}
