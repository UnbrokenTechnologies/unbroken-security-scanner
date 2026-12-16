"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  AlertTriangle,
  Bell,
  BookOpen,
  Bot,
  CalendarClock,
  CheckCircle2,
  Code2,
  CreditCard,
  Cpu,
  Database,
  FileSpreadsheet,
  FolderGit2,
  Globe,
  HardDrive,
  History,
  KeyRound,
  LayoutDashboard,
  Lock,
  Menu,
  Monitor,
  Moon,
  PackageSearch,
  PlayCircle,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Store,
  Sun,
  Users,
  Webhook,
  Wrench,
} from "lucide-react";
import { useUi } from "@/components/Providers";

const NAV_GROUPS = [
  {
    label: "Command Center",
    items: [
      { href: "/", label: "Dashboard", icon: LayoutDashboard },
      { href: "/projects", label: "Projects", icon: FolderGit2 },
      { href: "/scans/new", label: "New Security Scan", icon: PlayCircle },
      { href: "/scans/live", label: "Live Scan Monitor", icon: Activity },
      { href: "/scans/history", label: "Scan History", icon: History },
      { href: "/vulnerabilities", label: "Vulnerability Center", icon: ShieldAlert },
    ],
  },
  {
    label: "Security Modules",
    items: [
      { href: "/modules/source-code", label: "Source Code Security", icon: Code2 },
      { href: "/modules/website", label: "Website Security", icon: Globe },
      { href: "/modules/api", label: "API Security", icon: Webhook },
      { href: "/modules/database", label: "Database Security", icon: Database },
      { href: "/modules/supabase", label: "Supabase Security", icon: ShieldCheck },
      { href: "/modules/authentication", label: "Authentication Security", icon: Lock },
      { href: "/modules/mobile", label: "Mobile App Security", icon: Smartphone },
      { href: "/modules/windows", label: "Windows Software Security", icon: Monitor },
      { href: "/modules/payment", label: "Payment Security", icon: CreditCard },
      { href: "/modules/erp", label: "ERP Security", icon: Store },
      { href: "/modules/dependencies", label: "Dependency Security", icon: PackageSearch },
      { href: "/modules/secrets", label: "Secret Detection", icon: KeyRound },
      { href: "/modules/infrastructure", label: "Infrastructure Security", icon: Server },
    ],
  },
  {
    label: "Remediation & Governance",
    items: [
      { href: "/fix-center", label: "Security Fix Center", icon: Wrench },
      { href: "/ai-assistant", label: "AI Security Assistant", icon: Bot },
      { href: "/compliance", label: "Compliance Center", icon: CheckCircle2 },
      { href: "/reports", label: "Security Reports", icon: FileSpreadsheet },
    ],
  },
  {
    label: "Platform & Operations",
    items: [
      { href: "/scanners", label: "Scanner Manager", icon: Cpu },
      { href: "/schedules", label: "Scheduled Scans", icon: CalendarClock },
      { href: "/notifications", label: "Notifications", icon: Bell },
      { href: "/audit-logs", label: "Audit Logs", icon: AlertTriangle },
      { href: "/users", label: "User Management", icon: Users },
      { href: "/settings", label: "Settings", icon: Settings },
      { href: "/help", label: "Help and Documentation", icon: BookOpen },
    ],
  },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { darkMode, toggleDarkMode } = useUi();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#090F1E] text-slate-900 dark:text-slate-100">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-slate-900 text-slate-200 border-r border-slate-800 flex flex-col transition-transform lg:static lg:translate-x-0 ${
          sidebarOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div className="px-4 py-4 border-b border-slate-800 flex items-center gap-3">
          <div className="h-9 w-9 rounded-lg bg-cyan-500/20 border border-cyan-500/40 flex items-center justify-center text-cyan-400">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-white">Unbroken Scanner</div>
            <div className="text-[11px] text-cyan-400">Unbroken Technologies</div>
          </div>
        </div>

        <nav className="flex-1 overflow-y-auto px-3 py-3 space-y-5">
          {NAV_GROUPS.map((group) => (
            <div key={group.label}>
              <div className="px-2 mb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const Icon = item.icon;
                  const active = pathname === item.href;
                  return (
                    <Link
                      key={item.href}
                      href={item.href}
                      onClick={() => setSidebarOpen(false)}
                      className={`flex items-center gap-2.5 px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors ${
                        active
                          ? "bg-cyan-500/15 text-cyan-300 border border-cyan-500/30"
                          : "text-slate-300 hover:bg-slate-800/80 hover:text-white"
                      }`}
                    >
                      <Icon className="h-4 w-4 shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </Link>
                  );
                })}
              </div>
            </div>
          ))}
        </nav>

        <div className="p-3 border-t border-slate-800 text-[11px] text-slate-400 flex items-center justify-between">
          <span className="flex items-center gap-1.5">
            <HardDrive className="h-3.5 w-3.5 text-cyan-400" />
            Local-First Mode
          </span>
          <span>v1.0.0</span>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-900/80 backdrop-blur px-4 lg:px-6 flex items-center justify-between sticky top-0 z-30">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setSidebarOpen((s) => !s)}
              className="lg:hidden p-2 rounded-md border border-slate-300 dark:border-slate-700"
              aria-label="Toggle Menu"
            >
              <Menu className="h-4 w-4" />
            </button>
            <span className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Authorized Defensive Security Testing & Audit Platform
            </span>
          </div>
          <div className="flex items-center gap-2">
            <Link
              href="/scans/new"
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition-colors"
            >
              <PlayCircle className="h-3.5 w-3.5" /> New Scan
            </Link>
            <button
              onClick={toggleDarkMode}
              className="p-2 rounded-md border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800"
              aria-label="Toggle theme"
              title="Toggle Light/Dark Mode"
            >
              {darkMode ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-slate-700" />}
            </button>
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6 max-w-[1600px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
