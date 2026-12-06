// Recon playbooks run only through the main process: the target must be a bare host, the scope
// gate runs before a command exists, and every argument is shell-quoted.
import { test, group, assert } from "../harness.mjs";
import { execFileSync } from "node:child_process";
import PB from "../../lib/scope/playbooks.js";
import O from "../../lib/ownership.js";
import { ScopeEnforcer } from "../../lib/scope/enforce.js";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const { playbookTarget, playbookCommand, preparePlaybook, listPlaybooks, shq } = PB;
const IFS = { lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }], vboxnet0: [{ address: "192.168.56.1", netmask: "255.255.255.0", family: "IPv4" }] };

group("scope.playbooks: main-process playbooks", () => {
  test("a target must equal its own normalized host", () => {
    for (const t of ["example.com", "shop.example.com", "192.168.56.101", "127.0.0.1", "::1", "localhost"]) assert.equal(playbookTarget(t), t, t);
    const bad = ["", " example.com", "example.com ", "Example.com", "example.com.", "https://example.com", "example.com/path", "example.com:8080",
      "user@example.com", "[::1]", "192.168.56.0/24", "-oX", "--script=x", "example.com;id", "example.com && id", "$(id)", "`id`",
      "a b", "example.com|nc", "x'y.com", "x\"y.com", "ex\nample.com", "a..b.com", "*.example.com"];
    for (const t of bad) assert.equal(playbookTarget(t), null, JSON.stringify(t));
  });

  test("every argument is single-quoted, the target included", () => {
    for (const pb of listPlaybooks()) {
      const r = playbookCommand(pb.id, "example.com");
      assert.ok(r.cmd, pb.id);
      assert.ok(r.cmd.includes("'example.com'") || r.cmd.includes("'https://example.com'"), pb.id);
      // outside quotes only separators remain: strip quoted runs and check what is left
      const outside = r.cmd.replace(/'[^']*'/g, "Q");
      assert.ok(/^[Q\s;|]*$/.test(outside.replace(/\becho\b/g, "")), pb.id + ": " + outside);
    }
  });

  test("shq survives the shell unchanged", () => {
    if (process.platform === "win32") return;
    for (const s of ["a'b", "$(id)", "`id`", "a b;c", "--x"]) assert.equal(execFileSync("/bin/sh", ["-c", "printf %s " + shq(s)]).toString(), s);
  });

  test("an unknown playbook or a bad target never reaches the gate", async () => {
    let calls = 0; const enforce = async () => { calls++; return { allowed: true }; };
    assert.equal((await preparePlaybook("nope", "example.com", enforce)).ok, false);
    assert.equal((await preparePlaybook("quick", "example.com;id", enforce)).ok, false);
    assert.equal(calls, 0);
  });

  test("the gate runs as a scan before any command is handed back", async () => {
    const seen = [];
    const deny = async (k, t) => { seen.push([k, t]); return { allowed: false, reason: "no" }; };
    const r = await preparePlaybook("quick", "shop.example.com", deny);
    assert.deepEqual(seen, [["scan", "shop.example.com"]]);
    assert.equal(r.ok, false); assert.equal(r.cmd, undefined); assert.equal(r.refused.reason, "no");
    assert.equal((await preparePlaybook("quick", "x.example.com", async () => { throw new Error("boom"); })).ok, false);
    assert.equal((await preparePlaybook("quick", "x.example.com", null)).ok, false);
  });

  test("nmapArgs: TCP connect + versions only, validated target and ports, -- before the host", () => {
    const { nmapArgs } = PB;
    const r = nmapArgs({ target: "example.com", ports: "22,80,443", scripts: true });
    assert.deepEqual(r.args, ["-sT", "-Pn", "-sV", "-sC", "-p", "22,80,443", "--", "example.com"]);
    assert.deepEqual(nmapArgs({ target: "192.168.56.0/24" }).args, ["-sT", "-Pn", "-sV", "--", "192.168.56.0/24"]);
    for (const t of ["-sS", "-O", "--script=x", "example.com -O", "a b", "example.com;id", "https://example.com", "", "2001:db8::/32"])
      assert.ok(nmapArgs({ target: t }).error, JSON.stringify(t));
    for (const p of ["-sS", "80 -O", "80;id", "a", "80,", "1-"]) assert.ok(nmapArgs({ target: "example.com", ports: p }).error, p);
    for (const o of [{ target: "example.com", flags: "-sS -O" }, { target: "example.com", scripts: true, ports: "1-1000" }]) {
      const a = nmapArgs(o).args;
      for (const bad of ["-sS", "-O", "-sU", "-A", "--script"]) assert.ok(!a.includes(bad), bad);
    }
  });

  test("with the real enforcer: a remote host is refused, this machine and a verified domain run", async () => {
    const cwd = mkdtempSync(join(tmpdir(), "dn-pb-"));
    try {
      const own = O.createOwnership({ store: O.memoryStore({ tokens: { "example.com": "tok" }, verified: { "example.com": { method: "dns", at: Date.now() } } }), interfaces: IFS,
        resolveTxt: async (n) => { if (n === "_darknode-verify.example.com") return [["darknode-verify=tok"]]; throw new Error("ENODATA"); }, fetchText: async () => ({ status: 404, body: "" }) }); // proof looked up live
      const sc = new ScopeEnforcer(cwd, { ownership: own });
      const enforce = (k, t) => sc.enforce(k, t);
      const refused = await preparePlaybook("quick", "8.8.8.8", enforce);
      assert.equal(refused.ok, false); assert.ok(refused.refused && refused.refused.reason);
      assert.equal((await preparePlaybook("quick", "other.org", enforce)).ok, false);
      for (const t of ["127.0.0.1", "192.168.56.101", "www.example.com"]) assert.equal((await preparePlaybook("quick", t, enforce)).ok, true, t);
    } finally { rmSync(cwd, { recursive: true, force: true }); }
  });
});
