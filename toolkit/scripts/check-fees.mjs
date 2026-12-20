#!/usr/bin/env node
// Zero-fee invariant (owner 2026-11-10: "completely free. No fees are collected anywhere on the site. Just make it
// infrastructure not a profit center."). The only cost of using Redacted is what the Solana network and the
// third-party venues themselves charge. This guard fails if a fee of ours comes back: the old fee module, the old
// fee wallet, or any integrator / referral / platform fee field passed to a venue with a value other than zero.
import { execSync } from "node:child_process";

const SCAN = "apps/web/app apps/web/lib apps/web/components extension/src packages";
const grep = (pattern) => execSync(`grep -rEn --include='*.ts' --include='*.tsx' --include='*.js' --include='*.mjs' --exclude-dir=node_modules --exclude-dir=.next '${pattern}' ${SCAN} 2>/dev/null || true`, { encoding: "utf8" })
  .split("\n").filter(Boolean);

const venueFeeFields = "platformFee|referralAccount|referrerAccount|feeAccount|integratorFee|integratorReferrer|partnerFee";
// Card swaps read the quoted fee to refuse it. These exact lines type or inspect the response,
// or supply fixture quotes.
const cardFeeReads = new Set([
  'packages/vault-sdk/src/card-swap.ts:type Quote = JupiterQuote & { platformFee?: unknown };',
  'packages/vault-sdk/src/card-swap.ts:  const quotedFee = q?.platformFee as { amount?: unknown; feeBps?: unknown } | null | undefined;',
  'packages/vault-sdk/test/card-cash.test.ts:  const q = { ...quote, slippageBps: 0, otherAmountThreshold: quote.outAmount, platformFee: { amount: "0", feeBps: 0 } };',
  'packages/vault-sdk/test/card-cash.test.ts:const feeQuote = { ...quote, platformFee: { amount: "5", feeBps: 1 } };',
]);
const venueFeePattern = new RegExp(venueFeeFields);
const forbiddenVenueFee = (line) => venueFeePattern.test(line) && !cardFeeReads.has(line.replace(/:\d+:/, ":"));
if (!forbiddenVenueFee("packages/vault-sdk/src/card-swap.ts:1:  return send({ platformFeeBps: 5 });"))
  throw new Error("Zero-fee self-test failed to catch a sent platform fee");

const problems = [
  // The fee layer that existed from 2026-09 to 2026-11-10 and the wallet it paid.
  ...grep("lib/fees|REDACTED_FEE_WALLET|payFlatFee|payPercentFee|flatFeeIx|feeTransferIx"),
  // Venue-side ways of taking a cut. deBridge's affiliateFeePercent is a required field of its API and is pinned to 0.
  ...grep(venueFeeFields).filter(forbiddenVenueFee),
  ...grep("affiliateFeePercent").filter((l) => !/affiliateFeePercent\?: number;|String\(p\.affiliateFeePercent \?\? 0\)/.test(l)),
  ...grep("affiliateFeePercent: *[^S ]"),
];

if (problems.length) {
  console.error("ZERO-FEE INVARIANT VIOLATED. Redacted collects no fees anywhere.");
  for (const l of [...new Set(problems)]) console.error("  " + l);
  process.exit(1);
}
console.log("OK: no Redacted fee anywhere (no fee module, no fee wallet, no integrator or referral fee).");
