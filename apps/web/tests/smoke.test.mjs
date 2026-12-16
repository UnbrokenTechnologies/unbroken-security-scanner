import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

test("Next.js production build output exists", () => {
  const buildIdPath = path.resolve(process.cwd(), ".next", "BUILD_ID");
  assert.equal(fs.existsSync(buildIdPath), true, "apps/web/.next/BUILD_ID should exist after npm run build");
});

test("Shared scoring-engine package builds and formats provisional scores", async () => {
  const mod = await import("../../../packages/scoring-engine/dist/index.js");
  assert.equal(mod.formatScoreLabel(null, true), "Insufficient Evidence");
  assert.equal(mod.formatScoreLabel(82.5, false), "82.5 / 100");
  assert.equal(mod.CATEGORY_WEIGHTS.source_code.weight, 20);
});
