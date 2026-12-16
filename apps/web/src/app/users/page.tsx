"use client";

import React, { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Users } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

export default function UsersPage() {
  const { pushToast } = useUi();
  const qc = useQueryClient();
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [role, setRole] = useState("security_engineer");

  const { data: users } = useQuery({ queryKey: ["users"], queryFn: () => apiFetch<any[]>("/api/users") });

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/users", {
        method: "POST",
        body: JSON.stringify({ username, display_name: displayName, password, role }),
      }),
    onSuccess: () => {
      pushToast("User created with PBKDF2-HMAC-SHA256 hashed credentials.", "success");
      setUsername("");
      setDisplayName("");
      setPassword("");
      qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Users className="h-5 w-5 text-cyan-500" /> User & RBAC Management
        </h1>
        <p className="text-xs text-slate-500">Manage role-based access control for network/multi-user deployments.</p>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
        <input value={username} onChange={(e) => setUsername(e.target.value)} placeholder="Username" className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700" />
        <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="Display Name" className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700" />
        <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} placeholder="Password (8+ chars)" className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700" />
        <select value={role} onChange={(e) => setRole(e.target.value)} className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700">
          <option value="super_admin">Super Admin</option>
          <option value="security_engineer">Security Engineer</option>
          <option value="auditor">Auditor</option>
          <option value="viewer">Viewer</option>
        </select>
        <button onClick={() => createMut.mutate()} disabled={!username || !password} className="px-4 py-2 rounded bg-cyan-600 text-white text-xs font-semibold disabled:opacity-50">
          Create User
        </button>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2 text-xs">
        {(users || []).map((u) => (
          <div key={u.id} className="flex justify-between p-2.5 rounded border border-slate-200 dark:border-slate-800">
            <div><strong>{u.username}</strong> ({u.display_name})</div>
            <div className="text-cyan-500 uppercase font-semibold">{u.roles}</div>
          </div>
        ))}
      </div>
    </div>
  );
}
