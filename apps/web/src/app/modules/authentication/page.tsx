"use client";
import { ModuleFindingsView } from "@/components/ModuleFindingsView";

export default function AuthenticationSecurityPage() {
  return (
    <ModuleFindingsView
      title="Authentication & Authorization Security"
      subtitle="Password policy, hashing, MFA, session/cookie/JWT validation, RBAC, horizontal & vertical privilege checks."
      categoryFilter="auth_authz"
    />
  );
}
