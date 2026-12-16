export const CATEGORY_WEIGHTS: Record<string, { label: string; weight: number }> = {
  source_code: { label: "Source Code Security", weight: 20 },
  auth_authz: { label: "Authentication and Authorization", weight: 20 },
  api: { label: "API Security", weight: 15 },
  database: { label: "Database Security", weight: 15 },
  dependency: { label: "Dependency Security", weight: 10 },
  secret: { label: "Secret Management", weight: 10 },
  infrastructure: { label: "Infrastructure Security", weight: 5 },
  configuration: { label: "Configuration Security", weight: 5 },
};

export function formatScoreLabel(score: number | null, isProvisional: boolean): string {
  if (score === null || score === undefined) return "Insufficient Evidence";
  return isProvisional ? `${score.toFixed(1)} (Provisional)` : `${score.toFixed(1)} / 100`;
}
