"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import { AlertCircle, Bot, ExternalLink, Search, ShieldAlert, Wrench } from "lucide-react";
import { apiFetch, severityBadgeClass } from "@/lib/api";

interface ModuleFindingsViewProps {
  title: string;
  subtitle: string;
  moduleFilter?: string;
  categoryFilter?: string;
  extraBanner?: React.ReactNode;
  children?: React.ReactNode;
}

export function ModuleFindingsView({
  title,
  subtitle,
  moduleFilter,
  categoryFilter,
  extraBanner,
  children,
}: ModuleFindingsViewProps) {
  const [severity, setSeverity] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [search, setSearch] = useState("");

  const params = new URLSearchParams();
  if (moduleFilter) params.set("module", moduleFilter);
  if (categoryFilter) params.set("category", categoryFilter);
  if (severity) params.set("severity", severity);
  if (statusFilter) params.set("status_filter", statusFilter);

  const { data: findings, isLoading, error, refetch } = useQuery({
    queryKey: ["vulns", moduleFilter, categoryFilter, severity, statusFilter],
    queryFn: () => apiFetch<any[]>(`/api/vulnerabilities?${params.toString()}`),
  });

  const filtered = (findings || []).filter(
    (f) =>
      !search ||
      f.title.toLowerCase().includes(search.toLowerCase()) ||
      f.rule_id.toLowerCase().includes(search.toLowerCase()) ||
      (f.project_name || "").toLowerCase().includes(search.toLowerCase())
  );

  return (
    <div className="space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">{title}</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{subtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => refetch()}
            className="px-3 py-1.5 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Refresh
          </button>
          <Link
            href="/scans/new"
            className="px-3 py-1.5 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
          >
            Run Scan
          </Link>
        </div>
      </div>

      {extraBanner}
      {children}

      {/* Filters */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-3 flex flex-wrap gap-3 items-center">
        <div className="relative flex-1 min-w-[200px]">
          <Search className="h-4 w-4 text-slate-400 absolute left-3 top-2.5" />
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search findings, rules, or projects..."
            className="w-full pl-9 pr-3 py-1.5 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
          />
        </div>
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-2.5 py-1.5 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          className="px-2.5 py-1.5 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
        >
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="in_progress">In Progress</option>
          <option value="fixed_pending_verification">Pending Verification</option>
          <option value="resolved">Resolved</option>
          <option value="accepted_risk">Accepted Risk</option>
          <option value="false_positive">False Positive</option>
        </select>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-950/30 border border-red-700 text-red-300 text-xs flex items-center gap-2">
          <AlertCircle className="h-4 w-4" />
          <span>Failed to load findings: {(error as Error).message}</span>
        </div>
      )}

      {isLoading ? (
        <div className="space-y-3">
          {[1, 2, 3].map((i) => (
            <div key={i} className="h-24 rounded-xl bg-slate-200 dark:bg-slate-800/60 animate-pulse" />
          ))}
        </div>
      ) : filtered.length === 0 ? (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center">
          <ShieldAlert className="h-8 w-8 text-slate-400 mx-auto mb-2" />
          <div className="text-sm font-semibold">No findings recorded for this view</div>
          <p className="text-xs text-slate-500 mt-1">
            Absence of automated findings does not guarantee security. Ensure relevant scanners are enabled and run a scan.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {filtered.map((f) => (
            <div
              key={f.id}
              className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-2 py-0.5 rounded text-[11px] font-bold uppercase ${severityBadgeClass(f.severity)}`}>
                      {f.severity}
                    </span>
                    <span className="text-sm font-semibold">{f.title}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap gap-3">
                    <span>Project: <strong>{f.project_name || f.project_id}</strong></span>
                    <span>Scanner: {f.scanner_name}</span>
                    <span>Rule: {f.rule_id}</span>
                    {f.cwe_id && <span>{f.cwe_id}</span>}
                    {f.cve_id && <span>{f.cve_id}</span>}
                    {f.owasp_category && <span>{f.owasp_category}</span>}
                    <span className="uppercase font-medium text-cyan-500">Status: {f.status}</span>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <Link
                    href={`/fix-center?vulnId=${f.id}`}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 text-xs font-medium"
                  >
                    <Wrench className="h-3.5 w-3.5" /> Fix Center
                  </Link>
                  <Link
                    href={`/ai-assistant?vulnId=${f.id}`}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-600/15 text-cyan-600 dark:text-cyan-400 border border-cyan-600/30 text-xs font-medium"
                  >
                    <Bot className="h-3.5 w-3.5" /> Ask AI
                  </Link>
                </div>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300">{f.description}</p>
              {f.affected_files && f.affected_files.length > 0 && (
                <div className="text-[11px] font-mono bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded p-2 overflow-x-auto">
                  {f.affected_files.map((af: any) => (
                    <div key={af.id}>
                      {af.file_path}{af.start_line ? `:${af.start_line}` : ""}
                      {af.snippet_redacted ? ` — ${af.snippet_redacted}` : ""}
                    </div>
                  ))}
                </div>
              )}
              <div className="text-xs text-emerald-700 dark:text-emerald-400">
                <strong>Remediation:</strong> {f.remediation_summary}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
