"use client";

import React from "react";
import Link from "next/link";
import { useQuery } from "@tanstack/react-query";
import {
  BarChart,
  Bar,
  CartesianGrid,
  LineChart,
  Line,
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  FolderGit2,
  PlayCircle,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import { apiFetch, severityBadgeClass } from "@/lib/api";

const SEV_COLORS: Record<string, string> = {
  critical: "#DC2626",
  high: "#EA580C",
  medium: "#D97706",
  low: "#0284C7",
  info: "#64748B",
};

export default function DashboardPage() {
  const { data, isLoading, error } = useQuery({
    queryKey: ["dashboard-summary"],
    queryFn: () => apiFetch<any>("/api/dashboard/summary"),
    refetchInterval: 10000,
  });

  if (isLoading) {
    return (
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        {[1, 2, 3, 4, 5, 6, 7, 8].map((i) => (
          <div key={i} className="h-28 rounded-xl bg-slate-200 dark:bg-slate-800/60 animate-pulse" />
        ))}
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="p-6 rounded-xl bg-red-950/30 border border-red-700 text-red-200 text-sm">
        Unable to connect to Unbroken Security Scanner backend API ({(error as Error)?.message}). Ensure the FastAPI server is running on port 8742.
      </div>
    );
  }

  const sevData = Object.entries(data.severity_counts || {}).map(([name, value]) => ({
    name: name.toUpperCase(),
    value: Number(value),
    color: SEV_COLORS[name] || "#64748B",
  }));

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Security Operations Dashboard</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Real-time assessment coverage, verified findings, remediation progress, and release readiness
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Link
            href="/projects"
            className="px-3 py-2 rounded-md border border-slate-300 dark:border-slate-700 text-xs font-semibold hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            Import Project
          </Link>
          <Link
            href="/scans/new"
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold"
          >
            <PlayCircle className="h-4 w-4" /> Start Security Scan
          </Link>
        </div>
      </div>

      {/* Top KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <KpiCard title="Total Projects" value={data.total_projects} icon={FolderGit2} sub="Imported & tracked" />
        <KpiCard title="Completed Scans" value={data.total_completed_scans} icon={Activity} sub="Full & partial runs" />
        <KpiCard
          title="Avg Assessment Score"
          value={data.average_assessment_score !== null ? `${data.average_assessment_score}` : "N/A"}
          icon={ShieldCheck}
          sub={`Avg coverage: ${data.average_scan_coverage}%`}
        />
        <KpiCard
          title="Remediation Progress"
          value={`${data.remediation_progress}%`}
          icon={CheckCircle2}
          sub={`${data.resolved_vulnerabilities} resolved / ${data.unresolved_vulnerabilities} open`}
        />
      </div>

      {/* Severity Cards */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
        {(["critical", "high", "medium", "low", "info"] as const).map((sev) => (
          <div
            key={sev}
            className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-3.5"
          >
            <div className="text-[11px] uppercase font-semibold text-slate-500">{sev}</div>
            <div className="text-2xl font-bold mt-1" style={{ color: SEV_COLORS[sev] }}>
              {data.severity_counts?.[sev] ?? 0}
            </div>
          </div>
        ))}
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
          <h2 className="text-sm font-semibold mb-3">Risk Distribution (Open Findings)</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={sevData} dataKey="value" nameKey="name" innerRadius={45} outerRadius={80}>
                  {sevData.map((entry, idx) => (
                    <Cell key={idx} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
          <h2 className="text-sm font-semibold mb-3">Findings by Category</h2>
          <div className="h-56">
            {data.findings_by_category?.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.findings_by_category}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="category" tick={{ fontSize: 10 }} />
                  <YAxis tick={{ fontSize: 10 }} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#06B6D4" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">No open findings yet</div>
            )}
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
          <h2 className="text-sm font-semibold mb-3">Security Score & Coverage Trend</h2>
          <div className="h-56">
            {data.security_trends?.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={data.security_trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.25} />
                  <XAxis dataKey="created_at" hide />
                  <YAxis domain={[0, 100]} tick={{ fontSize: 10 }} />
                  <Tooltip />
                  <Line type="monotone" dataKey="assessment_score" stroke="#06B6D4" strokeWidth={2} name="Score" />
                  <Line type="monotone" dataKey="scan_coverage" stroke="#22C55E" strokeWidth={2} name="Coverage %" />
                </LineChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-xs text-slate-500">Run scans to build trend history</div>
            )}
          </div>
        </div>
      </div>

      {/* Recent Scans & Findings by Project */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold">Recent Security Scans</h2>
            <Link href="/scans/history" className="text-xs text-cyan-500 hover:underline">
              View All
            </Link>
          </div>
          {data.recent_scans?.length === 0 ? (
            <p className="text-xs text-slate-500 py-6 text-center">No scans executed yet. Import a project to start.</p>
          ) : (
            <div className="space-y-2">
              {data.recent_scans.map((s: any) => (
                <Link
                  key={s.id}
                  href={`/scans/live?scanId=${s.id}`}
                  className="flex items-center justify-between p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800/60 text-xs"
                >
                  <div>
                    <div className="font-semibold">{s.project_name}</div>
                    <div className="text-[11px] text-slate-500">
                      Mode: {s.mode} • Status: {s.status} • Coverage: {s.scan_coverage ?? 0}%
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="font-bold text-cyan-500">
                      {s.assessment_score !== null && s.assessment_score !== undefined ? `${s.assessment_score}` : "Provisional"}
                    </div>
                    <div className="text-[10px] uppercase text-slate-400">{s.release_gate_status || "pending"}</div>
                  </div>
                </Link>
              ))}
            </div>
          )}
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold">Findings by Project & Release Readiness</h2>
            <Link href="/projects" className="text-xs text-cyan-500 hover:underline">
              Manage Projects
            </Link>
          </div>
          {data.findings_by_project?.length === 0 ? (
            <p className="text-xs text-slate-500 py-6 text-center">No projects imported yet.</p>
          ) : (
            <div className="space-y-2">
              {data.findings_by_project.map((p: any) => (
                <div
                  key={p.id}
                  className="flex items-center justify-between p-2.5 rounded-lg border border-slate-200 dark:border-slate-800 text-xs"
                >
                  <div className="font-semibold">{p.name}</div>
                  <div className="flex items-center gap-2">
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${severityBadgeClass("critical")}`}>
                      {p.critical_count || 0} CRIT
                    </span>
                    <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${severityBadgeClass("high")}`}>
                      {p.high_count || 0} HIGH
                    </span>
                    <span className="text-slate-500">{p.open_findings || 0} open</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Honest Security Notice */}
      <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-700 dark:text-amber-300 flex items-start gap-2.5">
        <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
        <div>
          <strong>Security Assessment Transparency:</strong> A numerical security score or zero automated findings never guarantees an application is secure. Always review untested controls, unsupported technologies, and business-logic checklists before production release.
        </div>
      </div>
    </div>
  );
}

function KpiCard({
  title,
  value,
  icon: Icon,
  sub,
}: {
  title: string;
  value: string | number;
  icon: React.ComponentType<{ className?: string }>;
  sub: string;
}) {
  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-slate-500 dark:text-slate-400">{title}</span>
        <Icon className="h-4 w-4 text-cyan-500" />
      </div>
      <div className="text-2xl font-bold mt-1.5">{value}</div>
      <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">{sub}</div>
    </div>
  );
}
