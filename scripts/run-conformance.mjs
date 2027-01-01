#!/usr/bin/env node
/**
 * Runs conformance/v0.3 against the built @bedstone/core, on Node or Bun. Build the package first:
 *
 *   corepack pnpm --filter @bedstone/core build
 *   node --no-warnings scripts/run-conformance.mjs
 *   bun scripts/run-conformance.mjs
 */
import "../packages/core/scripts/run-conformance.mjs";
