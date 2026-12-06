// Scope enforcement glue: the gate uses the injected ownership checker, logs every
// decision to the tamper-evident audit trail, and has no way to add an authorization.
import { test, group, assert } from "../harness.mjs";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ScopeEnforcer } from "../../lib/scope/enforce.js";
import O from "../../lib/ownership.js";
import P from "../../lib/policy.js";

const { auditVerify } = P;
const IFS = { lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }], vboxnet0: [{ address: "192.168.56.1", netmask: "255.255.255.0", family: "IPv4" }] };
function own(verified = {}) {
  // the proof is looked up live before every scan, so the DNS stub publishes it for `verified`
  return O.createOwnership({ store: O.memoryStore({ tokens: Object.fromEntries(Object.keys(verified).map((d) => [d, "tok"])), verified }), interfaces: IFS, random: () => "tok",
    resolveTxt: async (n) => { const d = n.replace(/^_darknode-verify\./, ""); if (verified[d] && n !== d) return [["darknode-verify=tok"]]; throw new Error("ENODATA"); }, fetchText: async () => ({ status: 404, body: "" }) });
}
function withCwd(fn) { const cwd = mkdtempSync(join(tmpdir(), "dn-scope-")); return Promise.resolve(fn(cwd)).finally(() => rmSync(cwd, { recursive: true, force: true })); }

group("scope.enforce: gate + audit trail", () => {
  test("refuses a remote scan, logs the refusal, and hands back the steps", () => withCwd(async (cwd) => {
    const d = await new ScopeEnforcer(cwd, { ownership: own() }).enforce("scan", "shop.example.com");
    assert.notOk(d.allowed);
    assert.ok(d.howTo && d.howTo.dns.value === "darknode-verify=tok");
    const log = readFileSync(join(cwd, ".nexus", "audit.jsonl"), "utf8");
    assert.ok(/"event":"scope.decision"/.test(log) && /"decision":"refused"/.test(log));
  }));
  test("permits localhost and the VirtualBox network without proof", () => withCwd(async (cwd) => {
    const e = new ScopeEnforcer(cwd, { ownership: own() });
    assert.ok((await e.enforce("scan", "localhost")).allowed);
    assert.ok((await e.enforce("fuzz", "http://192.168.56.10/")).allowed);
    assert.ok(auditVerify(cwd).ok);
  }));
  test("permits a verified domain from the injected store", () => withCwd(async (cwd) => {
    const e = new ScopeEnforcer(cwd, { ownership: own({ "example.com": { method: "dns", at: Date.now() } }) });
    const d = await e.enforce("scan", "www.example.com");
    assert.ok(d.allowed);
    assert.equal(d.basis, "verified:example.com");
  }));
  test("passive single requests pass for any host", () => withCwd(async (cwd) => {
    const e = new ScopeEnforcer(cwd, { ownership: own() });
    assert.ok((await e.enforce("tls", "example.net")).allowed);
    assert.ok((await e.enforce("http", "https://example.net/")).allowed);
  }));
  test("with no checker every active probe is refused", () => withCwd(async (cwd) => {
    assert.notOk((await new ScopeEnforcer(cwd).enforce("scan", "localhost")).allowed);
  }));
  test("the enforcer has no way to add, list or revoke attested records", () => withCwd(async (cwd) => {
    const e = new ScopeEnforcer(cwd, { ownership: own() });
    for (const k of ["addAuthorization", "revoke", "list", "records"]) assert.equal(e[k], undefined, k);
  }));
  test("tampering with the audit trail is detected", () => withCwd(async (cwd) => {
    const e = new ScopeEnforcer(cwd, { ownership: own() });
    await e.enforce("scan", "localhost"); await e.enforce("scan", "evil.com");
    const file = join(cwd, ".nexus", "audit.jsonl");
    const lines = readFileSync(file, "utf8").trim().split("\n");
    const first = JSON.parse(lines[0]); first.decision = "refused";
    lines[0] = JSON.stringify(first);
    writeFileSync(file, lines.join("\n") + "\n");
    assert.notOk(auditVerify(cwd).ok);
  }));
});
