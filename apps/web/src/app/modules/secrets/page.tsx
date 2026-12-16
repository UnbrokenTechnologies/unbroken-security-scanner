"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function SecretDetectionPage() {
  return (
    <ModuleFindingsView
      title="Secret Detection"
      subtitle="Pattern + entropy secret scanning via Built-in Secret Scanner, Gitleaks, and TruffleHog adapters. All detected secrets are redacted."
      categoryFilter="secret"
    />
  );
}
