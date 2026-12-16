"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function InfrastructureSecurityPage() {
  return (
    <ModuleFindingsView
      title="Infrastructure & Configuration Security"
      subtitle="Dockerfile, Docker Compose, IaC, and runtime configuration checks via Built-in Analyzer, Trivy, Checkov, and Hadolint."
      categoryFilter="infrastructure"
    />
  );
}
