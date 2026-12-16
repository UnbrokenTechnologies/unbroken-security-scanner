"use client";

import React from "react";
import { BookOpen } from "lucide-react";

export default function HelpPage() {
  return (
    <div className="max-w-4xl space-y-5 text-xs">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <BookOpen className="h-5 w-5 text-cyan-500" /> Help & Documentation
        </h1>
        <p className="text-slate-500">Unbroken Security Scanner — Windows Setup, Scoring Methodology, and Safe Usage Guidelines.</p>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
        <h2 className="text-sm font-bold">1. Transparent Security Scoring Weights</h2>
        <p>Source Code Security (20%), Authentication & Authorization (20%), API Security (15%), Database Security (15%), Dependency Security (10%), Secret Management (10%), Infrastructure Security (5%), Configuration Security (5%).</p>
        <p className="text-amber-500">Skipped, untested, or unsupported checks are NEVER counted as passed. A score is never a guarantee of security.</p>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
        <h2 className="text-sm font-bold">2. Native Windows vs Optional WSL2/Docker Scanners</h2>
        <p>Built-in SAST, Secret Scanner, SCA/SBOM, Supabase SQL Audit, OpenAPI/GraphQL Audit, Mobile APK/Flutter Static, and Windows PE Static analyzers run natively on Windows 10/11 with zero paid services. Bandit, Gitleaks, Trivy, OSV-Scanner, Checkov, Hadolint, and Syft also support native Windows binaries. Semgrep CE and MobSF are recommended via Docker or WSL2 on Windows.</p>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
        <h2 className="text-sm font-bold">3. Responsible & Authorized Assessment Scope</h2>
        <p>Only scan repositories, URLs, APIs, binaries, and databases you own or are explicitly authorized to assess. Active/destructive operations and brute-force credential attacks are prohibited.</p>
      </div>
    </div>
  );
}
