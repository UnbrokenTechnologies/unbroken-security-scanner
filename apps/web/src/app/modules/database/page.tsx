"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function DatabaseSecurityPage() {
  return (
    <ModuleFindingsView
      title="Database Security"
      subtitle="PostgreSQL, MySQL, SQLite migration review, privilege escalation, search_path safety, and read-only metadata checks."
      categoryFilter="database"
    />
  );
}
