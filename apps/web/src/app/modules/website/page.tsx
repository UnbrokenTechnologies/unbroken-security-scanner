"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function WebsiteSecurityPage() {
  return (
    <ModuleFindingsView
      title="Website Security"
      subtitle="Passive HTTP security header, CSP, HSTS, cookie attribute, TLS, and CORS verification (non-destructive by default)."
      moduleFilter="web_passive"
    />
  );
}
