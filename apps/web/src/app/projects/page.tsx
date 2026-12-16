"use client";

import React, { useState } from "react";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { FolderGit2, Plus, Trash2, Upload } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useUi } from "@/components/Providers";

const IMPORT_TYPES = [
  { value: "local_folder", label: "Local Project Folder", isUpload: false },
  { value: "github_public", label: "Public GitHub Repository URL", isUpload: false },
  { value: "github_private", label: "Private GitHub Repository (Authorized Token)", isUpload: false },
  { value: "zip_archive", label: "ZIP Archive Upload", isUpload: true },
  { value: "live_url", label: "Live Website URL (Authorized)", isUpload: false },
  { value: "localhost_url", label: "Localhost Development URL", isUpload: false },
  { value: "openapi_spec", label: "REST API OpenAPI/Swagger Spec", isUpload: true },
  { value: "postman_collection", label: "Postman Collection JSON", isUpload: true },
  { value: "android_apk", label: "Android APK File", isUpload: true },
  { value: "database_connection", label: "Database Connection (Read-Only)", isUpload: false },
  { value: "docker_image", label: "Docker Image Reference", isUpload: false },
  { value: "windows_binary", label: "Windows EXE / MSI File (Static)", isUpload: true },
];

export default function ProjectsPage() {
  const qc = useQueryClient();
  const { pushToast } = useUi();

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [sourceType, setSourceType] = useState("local_folder");
  const [location, setLocation] = useState("");
  const [branch, setBranch] = useState("");
  const [accessToken, setAccessToken] = useState("");
  const [exclusions, setExclusions] = useState("node_modules,dist,build,.next");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [fileObj, setFileObj] = useState<File | null>(null);

  const selectedMeta = IMPORT_TYPES.find((t) => t.value === sourceType)!;

  const { data: projects, isLoading } = useQuery({
    queryKey: ["projects"],
    queryFn: () => apiFetch<any[]>("/api/projects"),
  });

  const createMut = useMutation({
    mutationFn: async () => {
      if (selectedMeta.isUpload) {
        if (!fileObj) throw new Error("Please choose a file to upload.");
        const fd = new FormData();
        fd.append("name", name);
        fd.append("source_type", sourceType);
        fd.append("description", description);
        fd.append("file", fileObj);
        return apiFetch("/api/projects/upload", { method: "POST", body: fd });
      }
      return apiFetch("/api/projects", {
        method: "POST",
        body: JSON.stringify({
          name,
          description,
          source_type: sourceType,
          location,
          branch: branch || null,
          access_token: accessToken || null,
          exclusions: exclusions.split(",").map((s) => s.trim()).filter(Boolean),
          allow_private_network: allowPrivate,
        }),
      });
    },
    onSuccess: (res: any) => {
      pushToast(`Project '${res.name}' imported (${(res.detected_technologies || []).join(", ") || "ready"}).`, "success");
      setName("");
      setLocation("");
      setAccessToken("");
      setFileObj(null);
      qc.invalidateQueries({ queryKey: ["projects"] });
    },
    onError: (err: Error) => pushToast(err.message, "error"),
  });

  const deleteMut = useMutation({
    mutationFn: (id: string) => apiFetch(`/api/projects/${id}`, { method: "DELETE" }),
    onSuccess: () => {
      pushToast("Project deleted.", "info");
      qc.invalidateQueries({ queryKey: ["projects"] });
    },
    onError: (err: Error) => pushToast(err.message, "error"),
  });

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Projects & Import Center</h1>
        <p className="text-xs text-slate-500 dark:text-slate-400">
          Import repositories, local folders, ZIP archives, API specs, APKs, Windows binaries, databases, or authorized URLs (read-only by default).
        </p>
      </div>

      {/* Import Form */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          createMut.mutate();
        }}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
      >
        <div className="text-sm font-semibold flex items-center gap-2">
          <Plus className="h-4 w-4 text-cyan-500" /> Import New Project or Target
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-medium mb-1">Project Name *</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Retail POS API"
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Import Method *</label>
            <select
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            >
              {IMPORT_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="block text-xs font-medium mb-1">Description</label>
            <input
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Scope or owner notes"
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {selectedMeta.isUpload ? (
            <div>
              <label className="block text-xs font-medium mb-1">Select File *</label>
              <label className="flex items-center gap-2 px-3 py-2 rounded-md border border-dashed border-slate-400 dark:border-slate-700 cursor-pointer text-xs">
                <Upload className="h-4 w-4 text-cyan-500" />
                <span>{fileObj ? fileObj.name : "Choose archive, spec, APK, or EXE/MSI"}</span>
                <input type="file" className="hidden" onChange={(e) => setFileObj(e.target.files?.[0] || null)} />
              </label>
            </div>
          ) : (
            <div>
              <label className="block text-xs font-medium mb-1">Path / URL / Connection *</label>
              <input
                required
                value={location}
                onChange={(e) => setLocation(e.target.value)}
                placeholder={
                  sourceType === "local_folder"
                    ? "D:\\projects\\my-app"
                    : sourceType.includes("github")
                    ? "https://github.com/org/repo"
                    : sourceType === "localhost_url"
                    ? "http://127.0.0.1:3000"
                    : "Target URI or identifier"
                }
                className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </div>
          )}

          <div>
            <label className="block text-xs font-medium mb-1">Excluded Directories (comma-separated)</label>
            <input
              value={exclusions}
              onChange={(e) => setExclusions(e.target.value)}
              className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
            />
          </div>
        </div>

        {sourceType.includes("github") && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium mb-1">Branch (optional)</label>
              <input
                value={branch}
                onChange={(e) => setBranch(e.target.value)}
                placeholder="main"
                className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
              />
            </div>
            {sourceType === "github_private" && (
              <div>
                <label className="block text-xs font-medium mb-1">Authorized GitHub Token (encrypted at rest)</label>
                <input
                  type="password"
                  value={accessToken}
                  onChange={(e) => setAccessToken(e.target.value)}
                  placeholder="ghp_... / github_pat_..."
                  className="w-full px-3 py-2 text-xs rounded-md bg-slate-50 dark:bg-slate-950 border border-slate-300 dark:border-slate-700"
                />
              </div>
            )}
          </div>
        )}

        {(sourceType === "live_url" || sourceType === "localhost_url") && (
          <label className="flex items-center gap-2 text-xs">
            <input type="checkbox" checked={allowPrivate} onChange={(e) => setAllowPrivate(e.target.checked)} />
            <span>I explicitly authorize scanning this target (enable for localhost / private staging networks)</span>
          </label>
        )}

        <button
          type="submit"
          disabled={createMut.isPending}
          className="px-4 py-2 rounded-md bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold disabled:opacity-50"
        >
          {createMut.isPending ? "Importing & Detecting Tech..." : "Import Project"}
        </button>
      </form>

      {/* Projects List */}
      <div className="space-y-3">
        <h2 className="text-sm font-semibold">Imported Projects ({projects?.length || 0})</h2>
        {isLoading ? (
          <div className="h-24 rounded-xl bg-slate-200 dark:bg-slate-800 animate-pulse" />
        ) : (projects || []).length === 0 ? (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center text-xs text-slate-500">
            <FolderGit2 className="h-8 w-8 mx-auto mb-2 text-slate-400" />
            No projects imported yet. Use the form above to add a folder, repository, archive, API spec, APK, or URL.
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {(projects || []).map((p) => (
              <div
                key={p.id}
                className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5"
              >
                <div className="flex items-start justify-between">
                  <div>
                    <div className="text-sm font-bold">{p.name}</div>
                    <div className="text-[11px] text-slate-500">
                      Source: {p.source_type} {p.branch ? `(${p.branch})` : ""} {p.commit_sha ? `• ${p.commit_sha.slice(0, 8)}` : ""}
                    </div>
                  </div>
                  <button
                    onClick={() => deleteMut.mutate(p.id)}
                    className="p-1.5 rounded text-slate-400 hover:text-red-500"
                    title="Delete project"
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(p.detected_technologies || []).map((t: string) => (
                    <span
                      key={t}
                      className="px-2 py-0.5 rounded-full text-[10px] font-medium bg-cyan-500/15 text-cyan-600 dark:text-cyan-300 border border-cyan-500/30"
                    >
                      {t}
                    </span>
                  ))}
                </div>
                {p.unsupported_technologies?.length > 0 && (
                  <div className="text-[11px] text-amber-600 dark:text-amber-400 bg-amber-500/10 rounded p-2">
                    Unsupported technologies detected:{" "}
                    {p.unsupported_technologies.map((u: any) => u.technology).join(", ")}
                  </div>
                )}
                <div className="flex items-center justify-between text-xs pt-1 border-t border-slate-200 dark:border-slate-800">
                  <span>Open Findings: <strong>{p.open_findings ?? 0}</strong></span>
                  <span>Score: <strong>{p.latest_score ?? "Untested"}</strong></span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
