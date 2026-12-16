"use client";

import React, { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Download, RotateCcw, ShieldCheck, Wrench } from "lucide-react";
import { apiFetch, severityBadgeClass } from "@/lib/api";
import { useUi } from "@/components/Providers";

function FixCenterInner() {
  const sp = useSearchParams();
  const initialId = sp.get("vulnId") || "";
  const { pushToast } = useUi();
  const qc = useQueryClient();

  const [selectedId, setSelectedId] = useState(initialId);
  const [statusChoice, setStatusChoice] = useState("in_progress");
  const [assignee, setAssignee] = useState("");
  const [dueDate, setDueDate] = useState("");
  const [justification, setJustification] = useState("");
  const [fpEvidence, setFpEvidence] = useState("");
  const [explicitApply, setExplicitApply] = useState(false);

  const { data: vulns } = useQuery({
    queryKey: ["vulns-fix-center"],
    queryFn: () => apiFetch<any[]>("/api/vulnerabilities"),
  });

  const activeVuln = (vulns || []).find((v) => v.id === selectedId) || (vulns || [])[0];

  const triageMut = useMutation({
    mutationFn: () =>
      apiFetch(`/api/vulnerabilities/${activeVuln.id}/status`, {
        method: "PATCH",
        body: JSON.stringify({
          status: statusChoice,
          assigned_to: assignee || null,
          due_date: dueDate || null,
          justification: justification || null,
          evidence: fpEvidence || null,
          reason: `Updated in Fix Center to ${statusChoice}`,
        }),
      }),
    onSuccess: () => {
      pushToast("Vulnerability status updated.", "success");
      qc.invalidateQueries({ queryKey: ["vulns-fix-center"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  const applyMut = useMutation({
    mutationFn: (patchId: string) =>
      apiFetch(`/api/fixes/${patchId}/apply`, {
        method: "POST",
        body: JSON.stringify({ explicit_approval: explicitApply }),
      }),
    onSuccess: () => {
      pushToast("Fix applied with automatic backup. Re-run scan to verify resolution.", "success");
      setExplicitApply(false);
      qc.invalidateQueries({ queryKey: ["vulns-fix-center"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  const rollbackMut = useMutation({
    mutationFn: (patchId: string) => apiFetch(`/api/fixes/${patchId}/rollback`, { method: "POST" }),
    onSuccess: () => {
      pushToast("Patch rolled back from backup.", "info");
      qc.invalidateQueries({ queryKey: ["vulns-fix-center"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  const downloadPatch = () => {
    if (!activeVuln?.patch) return;
    const blob = new Blob([activeVuln.patch.unified_diff], { type: "text/plain" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${activeVuln.id}.patch`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Wrench className="h-5 w-5 text-cyan-500" /> Security Fix Center
        </h1>
        <p className="text-xs text-slate-500">
          Inspect code diffs, download patches, apply fixes with explicit approval & automatic backup, or triage findings.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Left List */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-3 space-y-2 max-h-[650px] overflow-y-auto">
          <div className="text-xs font-semibold px-1">Findings ({vulns?.length || 0})</div>
          {(vulns || []).map((v) => (
            <button
              key={v.id}
              onClick={() => setSelectedId(v.id)}
              className={`w-full text-left p-2.5 rounded-lg border text-xs transition-colors ${
                activeVuln?.id === v.id
                  ? "border-cyan-500 bg-cyan-500/10"
                  : "border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800"
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className={`px-1.5 py-0.5 rounded text-[10px] font-bold uppercase ${severityBadgeClass(v.severity)}`}>
                  {v.severity}
                </span>
                <span className="text-[10px] text-slate-500 uppercase">{v.status}</span>
              </div>
              <div className="font-semibold mt-1 line-clamp-2">{v.title}</div>
            </button>
          ))}
        </div>

        {/* Right Detail */}
        <div className="lg:col-span-2 space-y-4">
          {!activeVuln ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-xs text-slate-500">
              Select a finding to inspect remediation details and diffs.
            </div>
          ) : (
            <>
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`px-2 py-0.5 rounded text-[11px] font-bold uppercase ${severityBadgeClass(activeVuln.severity)}`}>
                    {activeVuln.severity}
                  </span>
                  <h2 className="text-base font-bold">{activeVuln.title}</h2>
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300">{activeVuln.description}</p>
                <div className="text-xs text-emerald-600 dark:text-emerald-400">
                  <strong>Recommended Remediation:</strong> {activeVuln.remediation_summary}
                </div>

                {activeVuln.patch ? (
                  <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
                    <div className="text-xs font-semibold">Patch Preview ({activeVuln.patch.file_path}) — Status: {activeVuln.patch.status}</div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                      <div className="p-3 rounded bg-red-950/20 border border-red-700/40">
                        <div className="text-[10px] uppercase text-red-400 mb-1">Existing Vulnerable Code</div>
                        <pre className="whitespace-pre-wrap">{activeVuln.patch.original_code}</pre>
                      </div>
                      <div className="p-3 rounded bg-emerald-950/20 border border-emerald-700/40">
                        <div className="text-[10px] uppercase text-emerald-400 mb-1">Proposed Secure Code</div>
                        <pre className="whitespace-pre-wrap">{activeVuln.patch.proposed_code}</pre>
                      </div>
                    </div>
                    <pre className="p-3 rounded bg-slate-950 text-slate-200 text-[11px] font-mono overflow-x-auto">
                      {activeVuln.patch.unified_diff}
                    </pre>
                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        onClick={() => {
                          navigator.clipboard.writeText(activeVuln.patch.proposed_code);
                          pushToast("Proposed fix copied to clipboard.", "success");
                        }}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs"
                      >
                        <Copy className="h-3.5 w-3.5" /> Copy Fix
                      </button>
                      <button
                        onClick={downloadPatch}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-slate-300 dark:border-slate-700 text-xs"
                      >
                        <Download className="h-3.5 w-3.5" /> Download .patch
                      </button>
                      {activeVuln.patch.status === "applied" ? (
                        <button
                          onClick={() => rollbackMut.mutate(activeVuln.patch.id)}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-amber-600 text-white text-xs font-semibold"
                        >
                          <RotateCcw className="h-3.5 w-3.5" /> Rollback Fix
                        </button>
                      ) : (
                        <div className="flex items-center gap-2">
                          <label className="flex items-center gap-1.5 text-xs">
                            <input
                              type="checkbox"
                              checked={explicitApply}
                              onChange={(e) => setExplicitApply(e.target.checked)}
                            />
                            <span>Approve file modification</span>
                          </label>
                          <button
                            onClick={() => applyMut.mutate(activeVuln.patch.id)}
                            disabled={!explicitApply || applyMut.isPending}
                            className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-cyan-600 text-white text-xs font-semibold disabled:opacity-50"
                          >
                            <Check className="h-3.5 w-3.5" /> Apply Fix (Backup First)
                          </button>
                        </div>
                      )}
                    </div>
                  </div>
                ) : (
                  <div className="text-xs text-slate-500 italic pt-2">
                    No automated single-line patch generated for this finding. Review the remediation guidance or consult the AI Security Assistant.
                  </div>
                )}
              </div>

              {/* Triage & Workflow */}
              <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
                <h3 className="text-sm font-semibold">Workflow, Assignment & Risk Acceptance</h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div>
                    <label className="block text-xs mb-1">Status</label>
                    <select
                      value={statusChoice}
                      onChange={(e) => setStatusChoice(e.target.value)}
                      className="w-full px-2.5 py-1.5 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                    >
                      <option value="open">Open</option>
                      <option value="in_progress">In Progress</option>
                      <option value="fixed_pending_verification">Fixed (Pending Verification)</option>
                      <option value="resolved">Resolved (Verified)</option>
                      <option value="accepted_risk">Accept Risk (Requires Justification)</option>
                      <option value="false_positive">False Positive (Requires Evidence)</option>
                    </select>
                  </div>
                  <div>
                    <label className="block text-xs mb-1">Assign Developer</label>
                    <input
                      value={assignee}
                      onChange={(e) => setAssignee(e.target.value)}
                      placeholder="username or email"
                      className="w-full px-2.5 py-1.5 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                    />
                  </div>
                  <div>
                    <label className="block text-xs mb-1">Remediation Due Date</label>
                    <input
                      type="date"
                      value={dueDate}
                      onChange={(e) => setDueDate(e.target.value)}
                      className="w-full px-2.5 py-1.5 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                    />
                  </div>
                </div>
                {statusChoice === "accepted_risk" && (
                  <textarea
                    rows={2}
                    value={justification}
                    onChange={(e) => setJustification(e.target.value)}
                    placeholder="Required justification for accepting residual risk..."
                    className="w-full p-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                  />
                )}
                {statusChoice === "false_positive" && (
                  <textarea
                    rows={2}
                    value={fpEvidence}
                    onChange={(e) => setFpEvidence(e.target.value)}
                    placeholder="Required evidence demonstrating why this finding is a false positive..."
                    className="w-full p-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                  />
                )}
                <button
                  onClick={() => triageMut.mutate()}
                  disabled={triageMut.isPending}
                  className="px-4 py-1.5 rounded bg-cyan-600 text-white text-xs font-semibold"
                >
                  Save Triage Update
                </button>
              </div>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

export default function FixCenterPage() {
  return (
    <Suspense fallback={<div className="text-xs text-slate-500">Loading Fix Center...</div>}>
      <FixCenterInner />
    </Suspense>
  );
}
