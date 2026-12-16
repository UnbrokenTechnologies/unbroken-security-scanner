"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function SourceCodeSecurityPage() {
  return (
    <ModuleFindingsView
      title="Source Code Security (SAST)"
      subtitle="Static application security testing via Built-in AST/Rules, Bandit, Semgrep CE, and SonarQube Community adapters."
      moduleFilter="source_code"
    />
  );
}
