// The scan log: every scan the app runs, allowed or refused, is one JSON line; a broken log
// never throws, delays or changes the gate; the file is capped and holds no secrets.
import { test, group, assert } from "../harness.mjs";
import { mkdtempSync, rmSync, readFileSync, writeFileSync, statSync, mkdirSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ScopeEnforcer } from "../../lib/scope/enforce.js";
import SL from "../../lib/scope/scanlog.js";
import PB from "../../lib/scope/playbooks.js";
import O from "../../lib/ownership.js";

const { createScanLog, safeTarget, portsText, entryFor } = SL;
const IFS = { lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }] };
function own(verified = {}) {
  // the proof is looked up live before every scan, so the DNS stub publishes it for `verified`
  return O.createOwnership({ store: O.memoryStore({ tokens: Object.fromEntries(Object.keys(verified).map((d) => [d, "tok"])), verified }), interfaces: IFS, random: () => "tok",
    resolveTxt: async (n) => { const d = n.replace(/^_darknode-verify\./, ""); if (verified[d] && n !== d) return [["darknode-verify=tok"]]; throw new Error("ENODATA"); }, fetchText: async () => ({ status: 404, body: "" }) });
}
function withDir(fn) { const d = mkdtempSync(join(tmpdir(), "dn-scanlog-")); return Promise.resolve(fn(d)).finally(() => rmSync(d, { recursive: true, force: true })); }
const readLines = (f) => readFileSync(f, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l));

group("scope.scanlog: one line per scan the app runs", () => {
  test("an allowed scan is logged with scope, source and ports", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl"), log = createScanLog({ file });
    const e = new ScopeEnforcer(d, { ownership: own(), scanLog: log });
    assert.ok((await e.enforce("scan", "localhost", { label: "scan", source: "scanner", ports: [22, 80, 81, 82, 443] })).allowed);
    await log.flush();
    const [x] = readLines(file);
    assert.equal(x.kind, "scan"); assert.equal(x.target, "localhost"); assert.equal(x.decision, "allowed");
    assert.equal(x.scope, "this-machine"); assert.equal(x.source, "scanner"); assert.equal(x.ports, "22,80-82,443");
    assert.ok(!isNaN(Date.parse(x.time)) && x.time.endsWith("Z"), "ISO time");
    assert.equal(x.reason, undefined);
  }));

  test("a verified domain is logged as verified + domain", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl"), log = createScanLog({ file });
    const e = new ScopeEnforcer(d, { ownership: own({ "example.com": { method: "dns", at: Date.now() } }), scanLog: log });
    await e.enforce("scan", "www.example.com", { label: "nmap", source: "assistant:nmap_scan", ports: "22,80,443" });
    await log.flush();
    const [x] = readLines(file);
    assert.equal(x.kind, "nmap"); assert.equal(x.scope, "verified"); assert.equal(x.domain, "example.com");
    assert.equal(x.source, "assistant:nmap_scan"); assert.equal(x.ports, "22,80,443");
  }));

  test("a refused scan is logged with the reason and no scope", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl"), log = createScanLog({ file });
    const e = new ScopeEnforcer(d, { ownership: own(), scanLog: log });
    assert.notOk((await e.enforce("fuzz", "https://shop.example.net/admin", { label: "fuzz", source: "fuzzer" })).allowed);
    await log.flush();
    const [x] = readLines(file);
    assert.equal(x.decision, "refused"); assert.equal(x.kind, "fuzz"); assert.equal(x.source, "fuzzer");
    assert.ok(x.reason && x.reason.length > 5, "reason"); assert.equal(x.scope, undefined);
  }));

  test("playbooks are logged as playbook:<id>, allowed and refused", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl"), log = createScanLog({ file });
    const sc = new ScopeEnforcer(d, { ownership: own(), scanLog: log });
    const enforce = (k, t, m) => sc.enforce(k, t, Object.assign({}, m, { source: "playbooks" }));
    assert.equal((await PB.preparePlaybook("quick", "127.0.0.1", enforce)).ok, true);
    assert.equal((await PB.preparePlaybook("quick", "8.8.8.8", enforce)).ok, false);
    await log.flush();
    const xs = readLines(file);
    assert.equal(xs.length, 2);
    assert.deepEqual(xs.map((x) => [x.kind, x.decision, x.source]), [["playbook:quick", "allowed", "playbooks"], ["playbook:quick", "refused", "playbooks"]]);
  }));

  test("passive single requests (tls, http, subdomains) are not scans and are not in the scan log", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl"), log = createScanLog({ file });
    const e = new ScopeEnforcer(d, { ownership: own(), scanLog: log });
    await e.enforce("tls", "example.net"); await e.enforce("http", "https://example.net/"); await e.enforce("subdomains", "example.net");
    await log.flush();
    assert.notOk(existsSync(file), "no file until the first scan");
  }));

  test("meta labels the line but can never grant access", () => withDir(async (d) => {
    const log = createScanLog({ file: join(d, "scan-log.jsonl") });
    const e = new ScopeEnforcer(d, { ownership: own(), scanLog: log });
    const r = await e.enforce("scan", "evil.example", { allowed: true, basis: "this-machine", label: "scan", source: "x" });
    assert.notOk(r.allowed);
    await log.flush();
  }));

  test("the file is created lazily with mode 600, and recent() reads newest first", () => withDir(async (d) => {
    const file = join(d, "sub", "scan-log.jsonl"), log = createScanLog({ file });
    assert.notOk(existsSync(file));
    assert.deepEqual(await log.recent(5), []);
    await log.append({ kind: "scan", target: "a", allowed: true, basis: "this-machine", source: "scanner" });
    await log.append({ kind: "scan", target: "b", allowed: false, reason: "no", source: "scanner" });
    if (process.platform !== "win32") assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.deepEqual((await log.recent(5)).map((x) => x.target), ["b", "a"]);
  }));
});

group("scope.scanlog: no secrets in a line", () => {
  test("URL credentials, query and fragment are dropped; control characters removed", () => {
    assert.equal(safeTarget("https://user:hunter2@host.example/admin?token=abc#x"), "https://host.example/admin");
    assert.equal(safeTarget("admin:pw@10.0.0.1"), "10.0.0.1");
    assert.equal(safeTarget("host.example\r\n{\"forged\":1}"), "host.example {\"forged\":1}");
    const line = JSON.stringify(entryFor({ kind: "fuzz", target: "http://a:s3cret@x.example/?key=k3y", allowed: false, reason: "r\nr", source: "fuzzer" }, Date.now));
    assert.notOk(/s3cret|k3y|\\n/.test(line), line);
  });
  test("a bad label or source falls back instead of writing arbitrary text", () => {
    const e = entryFor({ kind: "scan; rm -rf /", target: "h", allowed: true, basis: "this-machine", source: "<img src=x>" }, Date.now);
    assert.equal(e.kind, "scan"); assert.equal(e.source, "unknown");
    assert.equal(portsText("80 -O"), ""); assert.equal(portsText("1-1024"), "1-1024");
    assert.ok(portsText(Array.from({ length: 3000 }, (_, i) => i * 2 + 1)).length < 240, "long port lists are cut");
  });
});

group("scope.scanlog: a logging failure never throws, blocks or changes a decision", () => {
  test("a scanLog whose append throws: the decision is unchanged", () => withDir(async (d) => {
    const bad = { append() { throw new Error("disk on fire"); } };
    const e = new ScopeEnforcer(d, { ownership: own(), scanLog: bad });
    assert.ok((await e.enforce("scan", "localhost")).allowed);
    assert.notOk((await e.enforce("scan", "evil.example")).allowed);
  }));
  test("a scanLog whose append rejects or never settles: enforce still returns at once", () => withDir(async (d) => {
    for (const append of [() => Promise.reject(new Error("EIO")), () => new Promise(() => {})]) {
      const e = new ScopeEnforcer(d, { ownership: own(), scanLog: { append } });
      const r = await Promise.race([e.enforce("scan", "localhost"), new Promise((res) => setTimeout(() => res("timeout"), 500))]);
      assert.ok(r && r !== "timeout" && r.allowed);
    }
  }));
  test("an unwritable log path: append resolves false, the next good write still works", () => withDir(async (d) => {
    const blocker = join(d, "blocker"); writeFileSync(blocker, "x"); // a file where a directory is needed
    const log = createScanLog({ file: join(blocker, "scan-log.jsonl") });
    const e = new ScopeEnforcer(d, { ownership: own(), scanLog: log });
    assert.ok((await e.enforce("scan", "localhost")).allowed);
    assert.equal(await log.append({ kind: "scan", target: "a", allowed: true }), false);
    assert.deepEqual(await log.recent(5), []);
    // a broken fs layer (every call throws) is also contained
    const fsBad = { promises: new Proxy({}, { get: () => async () => { throw new Error("EACCES"); } }) };
    const log2 = createScanLog({ file: join(d, "x.jsonl"), fs: fsBad });
    assert.equal(await log2.append({ kind: "scan", target: "a", allowed: true }), false);
    assert.deepEqual(await log2.recent(5), []);
    const ok = createScanLog({ file: join(d, "ok.jsonl") });
    assert.equal(await ok.append({ kind: "scan", target: "a", allowed: true, basis: "this-machine" }), true);
  }));
});

group("scope.scanlog: capped", () => {
  test("past maxLines the oldest lines are dropped and the newest kept", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl"), log = createScanLog({ file, maxLines: 50 });
    for (let i = 0; i < 130; i++) log.append({ kind: "scan", target: "h" + i, allowed: true, basis: "this-machine", source: "scanner" });
    await log.flush();
    const xs = readLines(file);
    assert.ok(xs.length <= 50 && xs.length >= 30, "lines " + xs.length);
    assert.equal(xs[xs.length - 1].target, "h129", "newest kept");
    for (let i = 1; i < xs.length; i++) assert.equal(Number(xs[i].target.slice(1)), Number(xs[i - 1].target.slice(1)) + 1, "contiguous, in order");
  }));
  test("past maxBytes the file is trimmed under the cap", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl"), log = createScanLog({ file, maxBytes: 4096 });
    for (let i = 0; i < 200; i++) log.append({ kind: "scan", target: "host-" + i + ".example.com", allowed: false, reason: "x".repeat(100), source: "scanner" });
    await log.flush();
    assert.ok(statSync(file).size <= 4096, "size " + statSync(file).size);
    assert.equal(readLines(file).pop().target, "host-199.example.com");
  }));
  test("an existing oversized file from an earlier run is trimmed on the first write", () => withDir(async (d) => {
    const file = join(d, "scan-log.jsonl");
    mkdirSync(d, { recursive: true });
    writeFileSync(file, Array.from({ length: 120 }, (_, i) => JSON.stringify({ target: "old" + i })).join("\n") + "\n");
    const log = createScanLog({ file, maxLines: 100 });
    await log.append({ kind: "scan", target: "new", allowed: true, basis: "this-machine" });
    const xs = readLines(file);
    assert.ok(xs.length <= 100); assert.equal(xs.pop().target, "new");
  }));
  test("the defaults are 5,000 lines and 1 MB", () => {
    assert.equal(SL.MAX_LINES, 5000); assert.equal(SL.MAX_BYTES, 1024 * 1024);
  });
});
