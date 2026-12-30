// The released app must carry a Google sign-in client, and a build without one must stop.
import { test, group, assert } from "../harness.mjs";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import C from "../../lib/webshell/google-client.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const ID = "153127828172-abc123.apps.googleusercontent.com";
const write = (env, out) => spawnSync(process.execPath, [join(root, "scripts/write-google-client.mjs"), out], { encoding: "utf8", env: { PATH: process.env.PATH, SystemRoot: process.env.SystemRoot || "", ...env } });

group("webshell · packaged Google sign-in client", () => {
  test("the build step writes a client the app then uses", () => {
    const dir = mkdtempSync(join(tmpdir(), "dn-gc-")), out = join(dir, "c.json");
    try {
      const r = write({ DARKNODE_GOOGLE_CLIENT_ID: ID, DARKNODE_GOOGLE_CLIENT_SECRET: "made-up-value" }, out);
      assert.equal(r.status, 0, r.stderr);
      assert.deepEqual(C.pickClient({}, {}, C.readPackaged(out)), { clientId: ID, clientSecret: "made-up-value" });
      assert.ok(!(r.stdout + r.stderr).includes("made-up-value"), "the value is never printed");
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });

  test("the build step stops on a missing or wrong client, without printing it", () => {
    const out = join(tmpdir(), "dn-gc-never-" + process.pid + ".json");
    for (const env of [
      {},
      { DARKNODE_GOOGLE_CLIENT_ID: ID },
      { DARKNODE_GOOGLE_CLIENT_SECRET: "made-up-value" },
      { DARKNODE_GOOGLE_CLIENT_ID: "999-other.apps.googleusercontent.com", DARKNODE_GOOGLE_CLIENT_SECRET: "made-up-value" },
      { DARKNODE_GOOGLE_CLIENT_ID: ID, DARKNODE_GOOGLE_CLIENT_SECRET: "made-up-value\n" },
    ]) {
      const r = write(env, out);
      assert.equal(r.status, 1);
      assert.ok(!(r.stdout + r.stderr).includes("made-up-value"));
      assert.ok(!(r.stdout + r.stderr).includes("999-other"));
      assert.ok(!existsSync(out));
    }
  });

  test("a developer's own client wins, and an id never gets another client's secret", () => {
    const packaged = { clientId: ID, clientSecret: "p" };
    assert.deepEqual(C.pickClient({ DARKNODE_GOOGLE_CLIENT_ID: "e" }, { googleSignInClientId: "c", googleSignInClientSecret: "cs" }, packaged), { clientId: "e", clientSecret: "" });
    assert.deepEqual(C.pickClient({}, { googleSignInClientId: "c", googleSignInClientSecret: "cs" }, packaged), { clientId: "c", clientSecret: "cs" });
    assert.deepEqual(C.pickClient({}, { gmailClientId: "g", gmailClientSecret: "gs" }, C.readPackaged("/nonexistent")), { clientId: "g", clientSecret: "gs" });
    assert.deepEqual(C.pickClient({}, {}, C.readPackaged("/nonexistent")), { clientId: "", clientSecret: "" });
  });

  test("the release workflow writes the client before packaging, and it stays out of git", () => {
    const yml = readFileSync(join(root, ".github/workflows/build.yml"), "utf8");
    const step = yml.indexOf("node scripts/write-google-client.mjs");
    assert.ok(step > 0 && step < yml.indexOf("npm run dist:linux"));
    assert.ok(readFileSync(join(root, ".gitignore"), "utf8").split(/\r?\n/).includes("lib/webshell/google-client.json"));
  });
});
