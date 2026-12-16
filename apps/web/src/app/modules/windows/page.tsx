"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function WindowsSoftwareSecurityPage() {
  return (
    <ModuleFindingsView
      title="Windows Desktop Software Security (Static)"
      subtitle="PE/COFF header (ASLR, DEP/NX, CFG), Authenticode digital signature status, and embedded secret checks without executing binaries."
      moduleFilter="windows"
    />
  );
}
