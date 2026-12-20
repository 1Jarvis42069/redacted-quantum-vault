// For scripts that load the site's own modules (scripts/pq-v4-backup-test.ts): lets node resolve the site's "@/..." imports and relative imports written without ".ts".
import { registerHooks } from "node:module";
import { existsSync, statSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createRequire } from "node:module";
// @meteora-ag/dlmm's ES build imports a directory, which node refuses (bundlers do not): scripts get its CommonJS build.
const cjs = { "@meteora-ag/dlmm": pathToFileURL(createRequire(import.meta.url).resolve("@meteora-ag/dlmm")).href }; // resolved before the hook exists
const root = new URL("../", import.meta.url).pathname;
const file = (p) => { for (const e of ["", ".ts", ".tsx", "/index.ts"]) if (existsSync(p + e) && statSync(p + e).isFile()) return pathToFileURL(p + e).href; return null; };
registerHooks({ resolve(spec, ctx, next) {
  if (cjs[spec]) return next(cjs[spec], ctx);
  if (spec === "@redacted-usd/vault-sdk") return next(pathToFileURL(root + "../../packages/vault-sdk/src/index.ts").href, ctx); // the v5 SDK (tsconfig paths, next.config.mjs)
  if (spec === "@redacted-usd/pool-sdk") return next(pathToFileURL(root + "../../packages/pool-sdk/src/browser.ts").href, ctx); // pool UI entry, no CLI
  const p = spec.startsWith("@/") ? root + spec.slice(2) : spec.startsWith(".") && ctx.parentURL?.startsWith("file:") && !ctx.parentURL.includes("/node_modules/") ? fileURLToPath(new URL(spec, ctx.parentURL)) : null;
  // A relative specifier that already names a real .js/.cjs file must stay a path. Turning it into a
  // file URL makes CJS require throw "Cannot find module 'file://…'" (the offline .tmp-e2e checks).
  // An "@/" alias is not a path Node can load. Resolve it to the file even when it ends in .mjs or .json.
  if (p && spec.startsWith(".") && /\.(cjs|mjs|js|json)$/.test(spec) && existsSync(p) && statSync(p).isFile()) return next(spec, ctx);
  return next((p && file(p)) || spec, ctx);
} });
