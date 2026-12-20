// r29 improvement 8: relayFollow's status polls wait 0.5x..1.5x the interval (injected RNG).
import { test } from "node:test";
import assert from "node:assert/strict";
import { pollJitter } from "../src/relay.ts";

test("pollJitter spreads a poll interval over 0.5x..1.5x", () => {
  assert.equal(pollJitter(1000, () => 0), 500);
  assert.equal(pollJitter(1000, () => 0.5), 1000);
  assert.equal(pollJitter(1000, () => 0.999), 1499);
  const seen = new Set(Array.from({ length: 200 }, () => pollJitter(1000)));
  assert.ok(seen.size > 50, "the default RNG varies the wait");
  for (const v of seen) assert.ok(v >= 500 && v <= 1500, String(v));
});

test("relayFollow uses the jitter for its poll waits", async () => {
  const src = (await import("node:fs")).readFileSync(new URL("../src/relay.ts", import.meta.url), "utf8");
  assert.match(src, /await sleep\(pollJitter\(o\.pollMs \?\? 1000, o\.random\)\);/);
  assert.match(src, /Math\.max\(hint, pollJitter\(o\.pollMs \?\? 1000, o\.random\)\)/);
});
