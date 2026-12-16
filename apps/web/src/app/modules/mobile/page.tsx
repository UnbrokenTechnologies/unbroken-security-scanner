"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function MobileAppSecurityPage() {
  return (
    <ModuleFindingsView
      title="Mobile Application Security (Android APK & Flutter)"
      subtitle="Static Android APK manifest/signature analysis, Flutter storage/TLS rules, OWASP MASVS mapping, and optional MobSF adapter."
      moduleFilter="mobile"
    />
  );
}
