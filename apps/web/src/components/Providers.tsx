"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

interface ToastItem {
  id: string;
  title: string;
  type: "success" | "error" | "info";
}

interface UiContextType {
  darkMode: boolean;
  toggleDarkMode: () => void;
  pushToast: (title: string, type?: "success" | "error" | "info") => void;
}

const UiContext = createContext<UiContextType>({
  darkMode: true,
  toggleDarkMode: () => {},
  pushToast: () => {},
});

export function useUi() {
  return useContext(UiContext);
}

export function Providers({ children }: { children: React.ReactNode }) {
  const [queryClient] = useState(
    () =>
      new QueryClient({
        defaultOptions: { queries: { refetchOnWindowFocus: false, retry: 1 } },
      })
  );
  const [darkMode, setDarkMode] = useState(true);
  const [toasts, setToasts] = useState<ToastItem[]>([]);

  useEffect(() => {
    const saved = window.localStorage.getItem("uss_theme");
    const isDark = saved ? saved === "dark" : true;
    setDarkMode(isDark);
    document.documentElement.classList.toggle("dark", isDark);
  }, []);

  const toggleDarkMode = () => {
    setDarkMode((prev) => {
      const next = !prev;
      document.documentElement.classList.toggle("dark", next);
      window.localStorage.setItem("uss_theme", next ? "dark" : "light");
      return next;
    });
  };

  const pushToast = (title: string, type: "success" | "error" | "info" = "info") => {
    const id = Math.random().toString(36).slice(2);
    setToasts((prev) => [...prev, { id, title, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4500);
  };

  return (
    <QueryClientProvider client={queryClient}>
      <UiContext.Provider value={{ darkMode, toggleDarkMode, pushToast }}>
        {children}
        <div className="fixed bottom-4 right-4 z-50 flex flex-col gap-2 max-w-sm">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`rounded-lg px-4 py-3 text-sm font-medium shadow-lg border ${
                t.type === "error"
                  ? "bg-red-950 text-red-100 border-red-700"
                  : t.type === "success"
                  ? "bg-emerald-950 text-emerald-100 border-emerald-700"
                  : "bg-slate-900 text-slate-100 border-cyan-700"
              }`}
            >
              {t.title}
            </div>
          ))}
        </div>
      </UiContext.Provider>
    </QueryClientProvider>
  );
}
