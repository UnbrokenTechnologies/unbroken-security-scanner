"use client";

import React, { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { Lock, Settings } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

export default function SettingsPage() {
  const { pushToast } = useUi();
  const qc = useQueryClient();
  const [provider, setProvider] = useState("ollama");
  const [secretVal, setSecretVal] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [restorePath, setRestorePath] = useState("");
  const [restoreConfirm, setRestoreConfirm] = useState(false);

  const { data: backups } = useQuery({ queryKey: ["backups"], queryFn: () => apiFetch<any[]>("/api/backups") });

  const saveIntMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/integrations", {
        method: "POST",
        body: JSON.stringify({ provider, enabled: true, secret_value: secretVal || null }),
      }),
    onSuccess: () => {
      pushToast(`Integration '${provider}' saved (credentials encrypted at rest).`, "success");
      setSecretVal("");
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  const backupMut = useMutation({
    mutationFn: () => apiFetch("/api/backups", { method: "POST", body: JSON.stringify({ passphrase }) }),
    onSuccess: () => {
      pushToast("Encrypted backup created (excludes plaintext secrets).", "success");
      qc.invalidateQueries({ queryKey: ["backups"] });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  const restoreMut = useMutation({
    mutationFn: () =>
      apiFetch("/api/backups/restore", {
        method: "POST",
        body: JSON.stringify({ file_path: restorePath, passphrase, confirm: restoreConfirm }),
      }),
    onSuccess: () => pushToast("Database restored from encrypted backup.", "success"),
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Settings className="h-5 w-5 text-cyan-500" /> Settings, Encrypted Integrations & Backups
        </h1>
        <p className="text-xs text-slate-500">All API keys and tokens are encrypted with Fernet before persistence. Backups never export plaintext secrets.</p>
      </div>

      {/* Integrations */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
        <h2 className="text-sm font-semibold flex items-center gap-2"><Lock className="h-4 w-4 text-cyan-500" /> AI & Provider Credentials</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <select value={provider} onChange={(e) => setProvider(e.target.value)} className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700">
            <option value="ollama">Ollama (Local)</option>
            <option value="openai">OpenAI (Optional)</option>
            <option value="gemini">Google Gemini (Optional)</option>
            <option value="claude">Anthropic Claude (Optional)</option>
            <option value="github">GitHub Token (Optional)</option>
          </select>
          <input type="password" value={secretVal} onChange={(e) => setSecretVal(e.target.value)} placeholder="API Key / Token (encrypted)" className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700" />
          <button onClick={() => saveIntMut.mutate()} className="px-4 py-2 rounded bg-cyan-600 text-white text-xs font-semibold">
            Save Integration
          </button>
        </div>
      </div>

      {/* Encrypted Backup & Restore */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <h2 className="text-sm font-semibold">Encrypted Backup & Verified Restore</h2>
        <div className="flex flex-wrap gap-3">
          <input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} placeholder="Backup Passphrase (8+ chars)" className="px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700 flex-1 min-w-[200px]" />
          <button onClick={() => backupMut.mutate()} disabled={passphrase.length < 8} className="px-4 py-2 rounded bg-cyan-600 text-white text-xs font-semibold disabled:opacity-50">
            Create Encrypted Backup
          </button>
        </div>
        <div className="space-y-2 text-xs">
          {(backups || []).map((b) => (
            <div key={b.id} className="flex items-center justify-between p-2 rounded border border-slate-200 dark:border-slate-800">
              <span className="font-mono truncate max-w-md">{b.file_path}</span>
              <button onClick={() => setRestorePath(b.file_path)} className="text-cyan-500 hover:underline">Select for Restore</button>
            </div>
          ))}
        </div>
        {restorePath && (
          <div className="p-3 rounded bg-amber-500/10 border border-amber-500/30 space-y-2 text-xs">
            <div>Restore Target: <span className="font-mono">{restorePath}</span></div>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={restoreConfirm} onChange={(e) => setRestoreConfirm(e.target.checked)} />
              <span>I confirm overwriting the active database (pre-restore snapshot will be saved)</span>
            </label>
            <button onClick={() => restoreMut.mutate()} disabled={!restoreConfirm || passphrase.length < 8} className="px-3 py-1.5 rounded bg-amber-600 text-white font-semibold disabled:opacity-50">
              Execute Restore
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
