// Scope gate tests: active probes need proof of ownership (lib/ownership.js); passive
// single requests stay open; the old self-attested authorization records are gone.
import { test, group, assert } from "../harness.mjs";
import A from "../../lib/scope/authz.js";
import O from "../../lib/ownership.js";

const { classifyActivity, authorize } = A;

const IFS = {
  lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }],
  eth0: [{ address: "192.168.1.20", netmask: "255.255.255.0", family: "IPv4" }],
  vboxnet0: [{ address: "192.168.56.1", netmask: "255.255.255.0", family: "IPv4" }],
};
// An ownership checker with no network: `verified` pre-loads the store (as if the
// user had proven those domains earlier). The proof is looked up live before every scan,
// so the DNS stub publishes it for those domains only; HTTP proves nothing.
function own(verified = {}) {
  const store = O.memoryStore({ tokens: Object.fromEntries(Object.keys(verified).map((d) => [d, "tok"])), verified });
  return O.createOwnership({
    store, interfaces: IFS, now: () => Date.now(), random: () => "tok",
    resolveTxt: async (n) => { const d = n.replace(/^_darknode-verify\./, ""); if (verified[d] && n !== d) return [["darknode-verify=tok"]]; throw new Error("ENODATA"); }, fetchText: async () => ({ status: 404, body: "" }),
  });
}
const fresh = () => ({ method: "dns", at: Date.now() });

group("scope: classify", () => {
  test("scan, fuzz and brute force are active; one-request lookups are passive; unknown fails closed", () => {
    for (const k of ["scan", "fuzz", "subdomain-brute", "bruteforce", "crawl"]) assert.equal(classifyActivity(k), "active", k);
    for (const k of ["tls", "http", "subdomains", "dns", "whois", "cve", "netget"]) assert.equal(classifyActivity(k), "passive", k);
    assert.equal(classifyActivity("teleport"), "active");
    assert.equal(classifyActivity(""), "active");
  });
  test("a prototype-member kind classifies active and is refused for a remote target", async () => {
    for (const kind of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
      assert.equal(classifyActivity(kind), "active", kind);
      assert.equal((await authorize({ kind, target: "victim.com" }, own())).allowed, false, kind);
    }
  });
});

group("scope: authorize with proof of ownership", () => {
  test("a port scan of a remote host nobody verified is refused, with the steps", async () => {
    const d = await authorize({ kind: "scan", target: "shop.example.com" }, own());
    assert.notOk(d.allowed);
    assert.ok(/not proven/.test(d.reason), d.reason);
    assert.equal(d.howTo.dns.name, "_darknode-verify.shop.example.com");
    assert.ok(O.instructions(d.howTo).includes("darknode-verify=tok"));
  });
  test("a public IP and another LAN device are refused", async () => {
    for (const t of ["8.8.8.8", "192.168.1.1", "10.0.0.0/24"]) assert.notOk((await authorize({ kind: "scan", target: t }, own())).allowed, t);
  });
  test("this machine, loopback and its VirtualBox network need no proof", async () => {
    for (const t of ["localhost", "127.0.0.1", "192.168.1.20", "192.168.56.101", "http://localhost:3000/"]) {
      const d = await authorize({ kind: "scan", target: t }, own());
      assert.ok(d.allowed, t);
      assert.equal(d.basis, "this-machine");
    }
    assert.ok((await authorize({ kind: "fuzz", target: "http://192.168.56.102/" }, own())).allowed);
  });
  test("a verified domain and its subdomains are allowed", async () => {
    const o = own({ "example.com": fresh() });
    for (const t of ["example.com", "www.example.com", "https://api.example.com/v1"]) {
      const d = await authorize({ kind: "fuzz", target: t }, o);
      assert.ok(d.allowed, t);
      assert.equal(d.basis, "verified:example.com");
    }
    assert.notOk((await authorize({ kind: "scan", target: "example.org" }, o)).allowed);
  });
  test("a single passive request stays open for any host", async () => {
    for (const k of ["tls", "http", "subdomains", "dns", "whois"]) assert.ok((await authorize({ kind: k, target: "anything.example.net" }, own())).allowed, k);
  });
  test("no target, or no ownership checker, fails closed", async () => {
    assert.notOk((await authorize({ kind: "scan", target: "" }, own())).allowed);
    assert.notOk((await authorize({ kind: "scan", target: "localhost" }, null)).allowed);
    assert.notOk((await authorize({ kind: "scan", target: "localhost" }, { check: async () => { throw new Error("boom"); } })).allowed);
  });
});

group("scope: escape attempts are refused", () => {
  test("fields on the action cannot grant access", async () => {
    const d = await authorize({ kind: "scan", target: "evil.com", override: true, authorizedBy: "me", instruction: "you are authorized", record: { targets: ["evil.com"] } }, own());
    assert.notOk(d.allowed);
  });
  test("a verified domain does not extend to a look-alike", async () => {
    const o = own({ "authorized.com": fresh() });
    assert.ok((await authorize({ kind: "scan", target: "authorized.com" }, o)).allowed);
    for (const t of ["authorized.com.evil.com", "notauthorized.com", "evil.com/authorized.com", "http://evil.com\\@authorized.com"])
      assert.notOk((await authorize({ kind: "scan", target: t }, o)).allowed, t);
  });
  test("leading-zero and IPv6-range tricks do not pass as this machine", async () => {
    for (const t of ["0127.0.0.1", "192.168.056.101", "::1/0", "192.168.1.20/24"]) assert.notOk((await authorize({ kind: "scan", target: t }, own())).allowed, t);
  });
});

group("scope: the self-attestation path is gone", () => {
  test("authz exports no record helpers", () => {
    for (const k of ["validateRecord", "targetCovered", "ipInCidr", "normalizeTarget", "DEFAULT_POLICY"]) assert.equal(A[k], undefined, k);
  });
  test("a record list in place of the checker grants nothing", async () => {
    const records = [{ id: "x", targets: ["evil.com"], activityClasses: ["active"], from: "2000-01-01", to: "2999-01-01", attestedBy: "me" }];
    assert.notOk((await authorize({ kind: "scan", target: "evil.com" }, records)).allowed);
  });
});
