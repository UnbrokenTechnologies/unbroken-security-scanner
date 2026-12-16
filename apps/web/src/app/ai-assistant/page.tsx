"use client";

import React, { Suspense, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useQuery, useMutation } from "@tanstack/react-query";
import { Bot, ShieldAlert } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

function AiAssistantInner() {
  const sp = useSearchParams();
  const { pushToast } = useUi();
  const [vulnId, setVulnId] = useState(sp.get("vulnId") || "");
  const [provider, setProvider] = useState("none");
  const [language, setLanguage] = useState("en");
  const [modelName, setModelName] = useState("");
  const [cloudConsent, setCloudConsent] = useState(false);

  const { data: vulns } = useQuery({
    queryKey: ["vulns-ai"],
    queryFn: () => apiFetch<any[]>("/api/vulnerabilities"),
  });

  const explainMut = useMutation({
    mutationFn: () => {
      const targetId = vulnId || vulns?.[0]?.id;
      if (!targetId) throw new Error("No vulnerability selected.");
      return apiFetch<any>("/api/ai/explain", {
        method: "POST",
        body: JSON.stringify({
          vulnerability_id: targetId,
          provider,
          language,
          cloud_consent: cloudConsent,
          model_name: modelName || null,
        }),
      });
    },
    onError: (e: Error) => pushToast(e.message, "error"),
  });

  const isCloud = ["openai", "gemini", "claude"].includes(provider);

  return (
    <div className="max-w-4xl space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight flex items-center gap-2">
          <Bot className="h-5 w-5 text-cyan-500" /> AI Security Assistant (Optional)
        </h1>
        <p className="text-xs text-slate-500">
          Supports deterministic offline guidance, local Ollama models, and optional cloud AI (with explicit consent & secret redaction). Available in English and Bengali.
        </p>
      </div>

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">Linked Scanner Finding *</label>
            <select
              value={vulnId || vulns?.[0]?.id || ""}
              onChange={(e) => setVulnId(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            >
              {(vulns || []).map((v) => (
                <option key={v.id} value={v.id}>
                  [{v.severity.toUpperCase()}] {v.title}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Provider</label>
            <select
              value={provider}
              onChange={(e) => setProvider(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            >
              <option value="none">Offline Deterministic Explainer (No AI Required)</option>
              <option value="ollama">Local AI — Ollama (127.0.0.1:11434)</option>
              <option value="openai">Cloud — OpenAI (Consent + API Key Required)</option>
              <option value="gemini">Cloud — Google Gemini (Consent + API Key Required)</option>
              <option value="claude">Cloud — Anthropic Claude (Consent + API Key Required)</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">Explanation Language</label>
            <select
              value={language}
              onChange={(e) => setLanguage(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            >
              <option value="en">English</option>
              <option value="bn">Bengali (বাংলা)</option>
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Model Override (optional)</label>
            <input
              value={modelName}
              onChange={(e) => setModelName(e.target.value)}
              placeholder={provider === "ollama" ? "llama3.2" : "default provider model"}
              className="w-full px-3 py-2 text-xs rounded bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          </div>
        </div>

        {isCloud && (
          <label className="flex items-start gap-2 p-3 rounded bg-amber-500/10 border border-amber-500/30 text-xs text-amber-600 dark:text-amber-300">
            <input type="checkbox" checked={cloudConsent} onChange={(e) => setCloudConsent(e.target.checked)} className="mt-0.5" />
            <span>
              I explicitly consent to sending redacted finding metadata and snippet context to cloud provider <strong>{provider}</strong>. (Secrets are redacted prior to transmission.)
            </span>
          </label>
        )}

        <button
          onClick={() => explainMut.mutate()}
          disabled={explainMut.isPending || !vulns?.length}
          className="px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
        >
          {explainMut.isPending ? "Generating Guidance..." : "Explain & Suggest Remediation"}
        </button>
      </div>

      {explainMut.data && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3 text-xs">
          <div className="flex items-center justify-between">
            <span className="font-bold text-sm">AI Security Guidance ({explainMut.data.provider})</span>
            <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-500 uppercase">
              Confidence: {explainMut.data.confidence}
            </span>
          </div>
          <div>
            <strong>Simple Explanation:</strong>
            <p className="mt-1 text-slate-600 dark:text-slate-300">{explainMut.data.simple_explanation}</p>
          </div>
          <div>
            <strong>Business Impact:</strong>
            <p className="mt-1 text-slate-600 dark:text-slate-300">{explainMut.data.business_impact}</p>
          </div>
          <div>
            <strong>Recommended Remediation:</strong>
            <p className="mt-1 text-emerald-600 dark:text-emerald-400">{explainMut.data.recommended_remediation}</p>
          </div>
          {explainMut.data.unified_diff && (
            <pre className="p-3 rounded bg-slate-950 text-slate-200 font-mono overflow-x-auto">{explainMut.data.unified_diff}</pre>
          )}
          <div className="p-2.5 rounded bg-amber-500/10 text-amber-600 dark:text-amber-300 flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0" />
            <span>{explainMut.data.uncertainty_note} Manual approval required before modifying files.</span>
          </div>
        </div>
      )}
    </div>
  );
}

export default function AiAssistantPage() {
  return (
    <Suspense fallback={<div className="text-xs text-slate-500">Loading AI Assistant...</div>}>
      <AiAssistantInner />
    </Suspense>
  );
}
