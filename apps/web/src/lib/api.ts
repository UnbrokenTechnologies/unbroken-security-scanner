export const API_BASE =
  process.env.NEXT_PUBLIC_API_URL || "http://127.0.0.1:8742";

export function wsBaseUrl(): string {
  return API_BASE.replace(/^http/, "ws");
}

function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem("uss_access_token");
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });
  if (!res.ok) {
    let msg = `API error ${res.status}`;
    try {
      const errBody = await res.json();
      msg = errBody.detail || errBody.message || msg;
    } catch {
      // ignore parse failure
    }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}

export function severityBadgeClass(sev: string): string {
  switch (sev.toLowerCase()) {
    case "critical":
      return "bg-red-600/15 text-red-600 dark:text-red-400 border border-red-600/30";
    case "high":
      return "bg-orange-600/15 text-orange-600 dark:text-orange-400 border border-orange-600/30";
    case "medium":
      return "bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-500/30";
    case "low":
      return "bg-sky-600/15 text-sky-700 dark:text-sky-300 border border-sky-600/30";
    default:
      return "bg-slate-500/15 text-slate-600 dark:text-slate-300 border border-slate-500/30";
  }
}
