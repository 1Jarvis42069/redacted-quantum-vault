// READ-ONLY survey of recent mainnet Jupiter v6 swaps (public RPC; nothing is signed or sent). For each successful
// transaction with a top-level Jupiter instruction: the deepest stack height reached under it, compute units, and the
// raw transaction size. A pocket-wrapped route runs one level deeper (pocket [1] -> Jupiter [2] -> ...) and is larger
// by the pocket's overhead measured on localnet (cpmm-trade.cjs: +121 bytes and +3 accounts, or +187 bytes and +5
// accounts with the price check on). Fit rule per format: legacy/v0 <= 1232 bytes; v1 (SIMD-0385) <= 4096 bytes and
// <= 64 addresses.
// Usage: node jupiter-depth.cjs [rpc] [count]
const NM = process.env.SOLANA_NM || "/tmp/v7-r3/site/apps/web/node_modules/";
const w3 = require(NM + "@solana/web3.js");
const url = process.argv[2] || "https://api.mainnet-beta.solana.com";
const want = +(process.argv[3] || 150);
const JUP = "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4";
const MAX_STACK = 5, OVER = { off: [121, 3], on: [187, 5] };
const fitsSize = (r, [bytes, accts]) => r.version === 1 ? r.size + bytes <= 4096 && r.accounts + accts <= 64 : r.size + bytes <= 1232;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function rpc(method, params) {
  for (let a = 0; a < 6; a++) {
    const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    if (r.status === 429) { await sleep(2000 * (a + 1)); continue; }
    const j = await r.json();
    if (j.error) throw new Error(method + ": " + j.error.message);
    return j.result;
  }
  throw new Error(method + ": rate limited");
}

(async () => {
  const sigs = (await rpc("getSignaturesForAddress", [JUP, { limit: 1000 }])).filter((s) => !s.err);
  const rows = [];
  for (const s of sigs) {
    if (rows.length >= want) break;
    await sleep(400);
    let t, b;
    const cfg = (encoding) => [s.signature, { encoding, maxSupportedTransactionVersion: 1, commitment: "confirmed" }];
    try { t = await rpc("getTransaction", cfg("json")); await sleep(400); b = await rpc("getTransaction", cfg("base64")); }
    catch (e) { process.stderr.write(String(e) + "\n"); continue; }
    if (!t || !b || t.meta.err) continue;
    const raw = Buffer.from(b.transaction[0], "base64");
    const msg = t.transaction.message;
    const keys = [...msg.accountKeys, ...(t.meta.loadedAddresses?.writable || []), ...(t.meta.loadedAddresses?.readonly || [])];
    const top = msg.instructions.map((ix, i) => ({ i, prog: keys[ix.programIdIndex] })).filter((x) => x.prog === JUP);
    if (!top.length) continue; // Jupiter only reached by CPI from another program: not the case measured here
    let depth = 1;
    for (const inner of t.meta.innerInstructions || []) {
      if (!top.some((x) => x.i === inner.index)) continue;
      for (const ix of inner.instructions) depth = Math.max(depth, ix.stackHeight || 0);
    }
    rows.push({ depth, cu: t.meta.computeUnitsConsumed, size: raw.length, alts: (msg.addressTableLookups || []).length,
      version: t.version, accounts: keys.length });
    if (rows.length % 10 === 0) process.stderr.write(`${rows.length} sampled\n`);
  }
  const n = rows.length;
  const hist = (f) => rows.reduce((h, r) => ((h[f(r)] = (h[f(r)] || 0) + 1), h), {});
  const pct = (k) => ((100 * k) / n).toFixed(1) + "%";
  const q = (a, p) => a.slice().sort((x, y) => x - y)[Math.floor((a.length - 1) * p)];
  const out = {
    sampled: n, read_at: new Date().toISOString(), rpc: url.replace(/\?.*/, ""),
    max_stack_height_under_top_level_jupiter: hist((r) => r.depth),
    fit_depth_when_wrapped: pct(rows.filter((r) => r.depth + 1 <= MAX_STACK).length),
    size_bytes: { p50: q(rows.map((r) => r.size), 0.5), p90: q(rows.map((r) => r.size), 0.9), max: Math.max(...rows.map((r) => r.size)) },
    versions: hist((r) => r.version),
    accounts: { p50: q(rows.map((r) => r.accounts), 0.5), p90: q(rows.map((r) => r.accounts), 0.9), max: Math.max(...rows.map((r) => r.accounts)) },
    size_by_version: Object.fromEntries([...new Set(rows.map((r) => r.version))].map((v) => {
      const a = rows.filter((r) => r.version === v).map((r) => r.size);
      return [v, { n: a.length, p50: q(a, 0.5), p90: q(a, 0.9), max: Math.max(...a) }];
    })),
    fit_size_wrapped_check_off: pct(rows.filter((r) => fitsSize(r, OVER.off)).length),
    fit_size_wrapped_check_on: pct(rows.filter((r) => fitsSize(r, OVER.on)).length),
    fit_depth_and_size_check_on: pct(rows.filter((r) => r.depth + 1 <= MAX_STACK && fitsSize(r, OVER.on)).length),
    cu_whole_tx: { p50: q(rows.map((r) => r.cu), 0.5), p90: q(rows.map((r) => r.cu), 0.9), max: Math.max(...rows.map((r) => r.cu)) },
    using_lookup_tables: pct(rows.filter((r) => r.alts > 0).length),
  };
  console.log(JSON.stringify(out, null, 1));
})().catch((e) => { console.error(e); process.exit(1); });
