// Certificate checks may be off only where the point is to look at a target's own
// certificate or status. Nothing that sends data may skip them. A new use fails here.
import { test, group, assert } from "../harness.mjs";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const ALLOWED = [["lib/net/cert.js", 1], ["lib/recon/fuzz.js", 1]]; // certificate inspector; content fuzzer (reads status only)

group("hardening: TLS certificate checks", () => {
  test("are off only in the certificate inspector and the content fuzzer", () => {
    const found = [];
    const scan = (rel) => {
      const abs = path.join(root, rel);
      if (fs.statSync(abs).isDirectory()) { for (const n of fs.readdirSync(abs)) scan(rel + "/" + n); return; }
      if (!/\.(js|mjs|cjs)$/.test(rel)) return;
      const n = (fs.readFileSync(abs, "utf8").match(/rejectUnauthorized:\s*false|process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=/g) || []).length;
      if (n) found.push([rel, n]);
    };
    for (const rel of ["lib", "renderer", "main.js", "preload.js"]) if (fs.existsSync(path.join(root, rel))) scan(rel);
    assert.equal(JSON.stringify(found.sort()), JSON.stringify(ALLOWED));
  });
});
