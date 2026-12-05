// The open (ungated) checks stay single requests: a certificate check is one TLS connection
// per call, and a header check is one HTTP request per call (a redirect is followed only
// as part of that same request, at most 5 hops, each re-checked by the SSRF guard).
import { test, group, assert } from "../harness.mjs";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { EventEmitter } from "node:events";
import C from "../../lib/net/cert.js";
import G from "../../lib/net/guard.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const main = readFileSync(join(root, "main.js"), "utf8"), app = readFileSync(join(root, "renderer/app.js"), "utf8");
const handler = (ch) => { const h = main.indexOf('ipcMain.handle("' + ch + '"'); return main.slice(h, main.indexOf("ipcMain.handle(", h + 10)); };

function fakeConnect(counter) {
  return (opts, onConnect) => {
    counter.calls.push(opts);
    const s = new EventEmitter();
    s.getPeerCertificate = () => ({ subject: { CN: opts.host }, issuer: { CN: "Test CA" }, valid_from: "Jan 1 00:00:00 2026 GMT", valid_to: "Jan 1 00:00:00 2099 GMT", subjectaltname: "DNS:" + opts.host, fingerprint256: "AA", serialNumber: "01", bits: 2048 });
    s.getProtocol = () => "TLSv1.3"; s.getCipher = () => ({ name: "TLS_AES_128_GCM_SHA256" });
    s.end = () => { counter.ended++; }; s.destroy = () => {};
    setImmediate(onConnect);
    return s;
  };
}
const res = (status, location) => ({ status, headers: { get: (k) => (k.toLowerCase() === "location" ? location || null : null) } });
const pub = async () => false;

group("net.single-request: certificate and header checks are one request per call", () => {
  test("readCert opens exactly one TLS connection per call and closes it", async () => {
    const counter = { calls: [], ended: 0 };
    const r = await C.readCert("example.org", 443, { connect: fakeConnect(counter) });
    assert.ok(r.ok && r.cert.subject === "CN=example.org" && r.cert.daysLeft > 0);
    assert.equal(counter.calls.length, 1); assert.equal(counter.ended, 1);
    assert.equal(counter.calls[0].host, "example.org"); assert.equal(counter.calls[0].port, 443);
    await C.readCert("example.org", 443, { connect: fakeConnect(counter) });
    assert.equal(counter.calls.length, 2, "two calls, two connections");
  });

  test("readCert reports a connection error without retrying", async () => {
    let n = 0;
    const connect = () => { n++; const s = new EventEmitter(); setImmediate(() => s.emit("error", new Error("ECONNREFUSED"))); return s; };
    const r = await C.readCert("example.org", 443, { connect });
    assert.equal(r.ok, false); assert.equal(n, 1);
  });

  test("the HTTP request path sends one request for a non-redirect response", async () => {
    let n = 0;
    await G.safeFetch("https://example.org/", { method: "GET" }, { fetch: async () => { n++; return res(200); }, resolvesToPrivate: pub });
    assert.equal(n, 1);
  });

  test("a redirect is followed only within the same call, capped at 5 hops", async () => {
    let n = 0;
    try { await G.safeFetch("https://loop.example.org/", {}, { fetch: async () => { n++; return res(302, "/again"); }, resolvesToPrivate: pub }); } catch (_) {}
    assert.equal(n, 6, "first request + 5 redirect hops, then stop");
  });

  test("the main handlers make one request per call: no loops around the fetch or connect", () => {
    const tlsH = handler("tls:cert"), httpH = handler("http:request");
    assert.equal((tlsH.match(/readCert\(/g) || []).length, 1, "tls:cert calls readCert once");
    assert.equal((httpH.match(/safeFetch\(/g) || []).length, 1, "http:request calls safeFetch once");
    for (const h of [tlsH, httpH]) assert.notOk(/\bfor\s*\(|\bwhile\s*\(|\.map\(|\.forEach\(/.test(h.replace(/res\.headers\.forEach\(/, "")), "no loop in the handler");
    assert.ok(tlsH.includes('await scope().enforce("tls"') && httpH.includes('await scope().enforce("http"'), "both still pass through the gate (classed passive, so open)");
  });

  test("the Recon header and certificate buttons send one request per click", () => {
    const body = (id) => { const i = app.indexOf('$$("' + id + '").onclick'); return app.slice(i, app.indexOf("};", i)); };
    const h = body("hgo"), c = body("cgo");
    assert.equal((h.match(/S\.httpReq\(/g) || []).length, 1, "header check: one httpReq");
    assert.equal((c.match(/S\.tlsCert\(/g) || []).length, 1, "certificate check: one tlsCert");
    for (const b of [h, c]) assert.notOk(/\bfor\s*\(|\bwhile\s*\(|setInterval/.test(b), "no loop around the request");
  });
});
