#!/usr/bin/env node
/** Export a real capped fixture checked by the pinned native verifier. No wasm or network. */
import { writeFileSync, readFileSync } from "node:fs";
import { fixture, BIN } from "../test/fixtures.ts";
import { nativeVerifier } from "../src/verify.ts";
const pin = JSON.parse(readFileSync(new URL("../native/PIN.json", import.meta.url), "utf8"));
const b = fixture();
await nativeVerifier({ bin: BIN, sha256: pin.checkerSha256, cluster: "localnet" })({ programId: (await import("../test/fixtures.ts")).PROGRAM, ...b });
const enc = (x: Uint8Array) => Buffer.from(x).toString("base64");
writeFileSync(process.env.FIXTURE_PATH ?? "/tmp/f2-c2-fixture.json", JSON.stringify({ poolCommit: pin.poolCommit, recipient: b.recipient.toBase58(), publicBin: enc(b.publicBin), setupInput: enc(b.setupInput), queries: b.queries.map(enc) }));
console.log("exported native-checked capped fixture (47 parts)");
