"use strict";
// TLS certificate read: one connection to host:port per call, read the peer certificate,
// close. This is ordinary web traffic (the same handshake a browser makes), so the scope
// gate classes it as passive and leaves it open; it must stay a single connection.
// `deps.connect` is injectable for tests (defaults to tls.connect).
//
// Verified by test/net/single-request.test.mjs.

const tls = require("tls");

function readCert(host, port, deps) {
  const connect = (deps && deps.connect) || tls.connect;
  return new Promise((res) => {
    let done = false; const finish = (v) => { if (done) return; done = true; res(v); };
    let s;
    try {
      s = connect({ host, port, servername: host, rejectUnauthorized: false, timeout: 9000 }, () => {
        const c = s.getPeerCertificate(false);
        const flat = (o) => Object.entries(o || {}).map(([k, v]) => k + "=" + v).join(", ");
        finish({ ok: true, cert: {
          subject: flat(c.subject), issuer: flat(c.issuer), valid_from: c.valid_from, valid_to: c.valid_to,
          san: (c.subjectaltname || "").replace(/DNS:/g, ""), fingerprint256: c.fingerprint256, serial: c.serialNumber,
          bits: c.bits || "", protocol: s.getProtocol(), cipher: (s.getCipher() || {}).name,
          daysLeft: c.valid_to ? Math.round((new Date(c.valid_to) - Date.now()) / 86400000) : null,
        } });
        s.end();
      });
    } catch (e) { finish({ ok: false, error: (e && e.message) || String(e) }); return; }
    s.on("error", (e) => finish({ ok: false, error: e.message }));
    s.on("timeout", () => { try { s.destroy(); } catch (_) {} finish({ ok: false, error: "connection timed out" }); });
  });
}

module.exports = { readCert };
