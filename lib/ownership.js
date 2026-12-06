"use strict";
// Proof of ownership for active scans. A scan that touches a host other than this machine
// needs proof that the user controls it: a DNS TXT record or a file on the site, the same
// two methods search engines use. A box the user ticks is not proof, so there is none.
//
//   DNS   TXT record  _darknode-verify.<domain>  (or on <domain> itself)  =  darknode-verify=<token>
//         covers the domain and every subdomain.
//   File  https://<host>/.well-known/darknode-verify.txt  containing  darknode-verify=<token>
//         covers that exact host only (whoever runs a site can place a file, not run its DNS).
//
// Targets on this machine need no proof: loopback, this machine's own addresses, and the
// private virtual networks it hosts for its own VMs and containers (docker, libvirt,
// VirtualBox...). Only verified host NAMES unlock a target. An IP address that is not this
// machine is always refused, even one a verified domain resolves to: a domain pointing at an
// address does not prove you own the address (shared hosting, CDNs, a stale record). A range
// (anything ending in /<bits>) is refused unless all of it is on this machine. Anything else
// (another device on the LAN, an unverified name) is refused, with the steps.
//
// Pure apart from the injected I/O, so it is unit-tested without a network:
//   createOwnership({ file, resolveTxt, fetchText, interfaces, now, random })
// Zero dependencies (Node built-ins only). Shared by darknode-cli, darknode-app and the website.

const PREFIX = "darknode-verify=";
const WELL_KNOWN = "/.well-known/darknode-verify.txt";
const DAY = 86400000;
const VALID_DAYS = 30; // list() shows a proof as current when it was last seen live within this
// The proof is fetched again live before every scan; one live answer is reused this long in a process.
const LIVE_MS = 10 * 60000;
const RANGE_REFUSED = "A range can only be scanned when it is all on this machine (loopback, or its own VMs and containers). Scan a verified host instead.";
// A virtual interface's network counts only when it lies inside one of these private ranges,
// so a virtual interface that carries a public address cannot unlock a public network.
// (IPv6 private ranges are fc00::/7 and fe80::/10; IPv6 virtual networks are not counted at all.)
const PRIVATE_V4 = [["10.0.0.0", 8], ["172.16.0.0", 12], ["192.168.0.0", 16], ["100.64.0.0", 10]];
// interfaces this machine creates for its own VMs and containers
const VIRTUAL_IF = /^(docker\d*|br-[0-9a-f]+|virbr\d+|vboxnet\d+|vmnet\d+|lxdbr\d+|incusbr\d+|podman\d+|cni\d+)$/i;

// ---- target parsing ----------------------------------------------------------

// Reduce a raw argument (url, host:port, user@host, [v6]:port) to a bare lower-case host.
function hostOf(raw) {
  let s = String(raw || "").trim();
  if (!s) return "";
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, "");
  s = s.replace(/[/\\?#].*$/, ""); // URL() treats "\" as "/": http://evil.com\@127.0.0.1 is evil.com
  s = s.replace(/^[^@]*@/, "");
  if (s[0] === "[") { const m = s.match(/^\[([^\]]+)\]/); return (m ? m[1] : s).toLowerCase(); }
  if ((s.match(/:/g) || []).length === 1) s = s.replace(/:\d*$/, "");
  return s.toLowerCase().replace(/\.$/, "");
}

function v4ToInt(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(ip));
  if (!m) return null;
  // a leading zero is octal to inet_aton (curl, nmap, getaddrinfo): 0127.0.0.1 is 87.0.0.1
  if (m.slice(1).some((x) => x.length > 1 && x[0] === "0")) return null;
  const p = m.slice(1).map(Number);
  if (p.some((x) => x > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}
function inV4Net(ip, net, bits) {
  const a = v4ToInt(ip), b = v4ToInt(net);
  if (a === null || b === null) return false;
  const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}
// Is the network addr/bits wholly inside a private IPv4 range?
function privateV4Net(addr, bits) { return PRIVATE_V4.some(([net, nb]) => bits >= nb && inV4Net(addr, net, nb)); }
function maskBits(mask) { const n = v4ToInt(mask); if (n === null) return 32; let b = 0; for (let i = 31; i >= 0 && (n >>> i) & 1; i--) b++; return b; }
// IPv4 carried in IPv6 (::ffff:a.b.c.d, ::ffff:7f00:1, 64:ff9b::...) reaches that IPv4 host
function v4Inside(h) {
  const m = /^(?:::ffff:|64:ff9b::|::)(?:(\d+\.\d+\.\d+\.\d+)|([0-9a-f]{1,4}):([0-9a-f]{1,4}))$/i.exec(h);
  if (!m) return null;
  if (m[1]) return m[1];
  const a = parseInt(m[2], 16), b = parseInt(m[3], 16);
  return [a >> 8, a & 255, b >> 8, b & 255].join(".");
}
const isV6 = (h) => h.indexOf(":") !== -1;
const isIp = (h) => v4ToInt(h) !== null || isV6(h);
// a registrable-looking name: labels of letters, digits and hyphens, at least one dot
const isDomain = (h) => /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(h);

// ---- this machine --------------------------------------------------------------

// Is `host` (an address or "localhost") this machine, or a VM / container it hosts?
function isThisMachine(host, interfaces) {
  let h = hostOf(host);
  if (!h) return false;
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  const inner = v4Inside(h); if (inner) h = inner;
  if (h === "::1" || h === "::" || h === "0.0.0.0") return true;
  if (v4ToInt(h) !== null && inV4Net(h, "127.0.0.0", 8)) return true;
  const ifs = interfaces || {};
  for (const name of Object.keys(ifs)) {
    for (const a of ifs[name] || []) {
      if (!a || !a.address) continue;
      if (String(a.address).toLowerCase() === h) return true; // one of this machine's own addresses
      if (VIRTUAL_IF.test(name) && (a.family === "IPv4" || a.family === 4) && v4ToInt(h) !== null && privateV4Net(a.address, maskBits(a.netmask)) && inV4Net(h, a.address, maskBits(a.netmask))) return true; // its own private VM / container network
    }
  }
  return false;
}

// A range (10.0.0.0/24) is allowed only when every address in it is on this machine's own
// virtual networks or loopback; a range cannot be proven owned any other way.
function rangeOnThisMachine(raw, interfaces) {
  const m = /^\s*(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})\s*$/.exec(String(raw || ""));
  if (!m) return null;
  const net = m[1], bits = +m[2];
  if (bits > 32) return false;
  if (bits >= 8 && inV4Net(net, "127.0.0.0", 8)) return true;
  const ifs = interfaces || {};
  for (const name of Object.keys(ifs)) {
    if (!VIRTUAL_IF.test(name)) continue;
    for (const a of ifs[name] || []) {
      if (!a || !(a.family === "IPv4" || a.family === 4)) continue;
      const nb = maskBits(a.netmask);
      if (privateV4Net(a.address, nb) && bits >= nb && inV4Net(net, a.address, nb)) return true;
    }
  }
  return false;
}

// ---- store -----------------------------------------------------------------------

function fileStore(file, fs) {
  return {
    load() { try { const d = JSON.parse(fs.readFileSync(file, "utf8")); return { tokens: d.tokens || {}, verified: d.verified || {} }; } catch (_) { return { tokens: {}, verified: {} }; } },
    save(d) {
      const path = require("path");
      fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
      const tmp = file + ".tmp";
      fs.writeFileSync(tmp, JSON.stringify(d, null, 2), { mode: 0o600 });
      fs.renameSync(tmp, file);
    },
  };
}
function memoryStore(init) { let d = init || { tokens: {}, verified: {} }; return { load: () => JSON.parse(JSON.stringify(d)), save: (x) => { d = JSON.parse(JSON.stringify(x)); } }; }

// ---- the checker -------------------------------------------------------------------

function createOwnership(opts) {
  const o = opts || {};
  const store = o.store || (o.file ? fileStore(o.file, o.fs || require("fs")) : memoryStore());
  const now = o.now || (() => Date.now());
  const random = o.random || (() => require("crypto").randomBytes(16).toString("hex"));
  const interfaces = () => (typeof o.interfaces === "function" ? o.interfaces() : o.interfaces) || (() => { try { return require("os").networkInterfaces(); } catch (_) { return {}; } })();
  const resolveTxt = o.resolveTxt || ((name) => require("dns").promises.resolveTxt(name));
  const fetchText = o.fetchText || defaultFetchText;

  // the token the user publishes for `domain` (created once, then reused)
  function tokenFor(domainRaw) {
    const domain = hostOf(domainRaw);
    if (!isDomain(domain)) return { ok: false, error: "Enter a domain name, such as example.com." };
    const d = store.load();
    if (!d.tokens[domain]) { d.tokens[domain] = random(); store.save(d); }
    const value = PREFIX + d.tokens[domain];
    return {
      ok: true, domain, token: d.tokens[domain], value,
      dns: { type: "TXT", name: "_darknode-verify." + domain, value },
      file: { url: "https://" + domain + WELL_KNOWN, content: value },
    };
  }

  // Look for the proof. DNS first (covers subdomains), then the file (this host only).
  async function verify(domainRaw) {
    const t = tokenFor(domainRaw);
    if (!t.ok) return { ok: false, reason: t.error };
    const tried = [];
    for (const name of [t.dns.name, t.domain]) {
      try {
        const recs = await resolveTxt(name);
        if ((recs || []).some((r) => (Array.isArray(r) ? r.join("") : String(r)).trim() === t.value)) return save(t.domain, "dns");
        tried.push("no matching TXT record on " + name);
      } catch (e) { tried.push("no TXT record on " + name); }
    }
    try {
      const r = await fetchText(t.file.url);
      if (r && r.status === 200 && String(r.body || "").split(/\r?\n/).some((l) => l.trim() === t.value)) return save(t.domain, "file");
      tried.push(t.file.url + (r && r.status ? " answered " + r.status + (r.status === 200 ? " without the token" : "") : " could not be read"));
    } catch (e) { tried.push(t.file.url + " could not be read"); }
    return { ok: false, domain: t.domain, reason: "No proof found: " + tried.join("; ") + ".", howTo: t };
  }
  function save(domain, method) {
    const d = store.load();
    d.verified[domain] = { method, at: now() };
    store.save(d);
    return { ok: true, domain, method };
  }

  const fresh = (rec) => rec && now() - rec.at < VALID_DAYS * DAY;
  // ownership.json only says which domains the user verified and with which token. It is not
  // trusted as proof: before a scan the DNS record or the file is looked up again, so editing the
  // file grants nothing and a domain whose record was removed, or that changed hands, drops out
  // at once. A live answer is reused for LIVE_MS in this process so one command with many targets
  // does not repeat the lookup. A file proof covers only its own host; a parent needs DNS.
  const live = new Map(); // domain -> { at, method }
  async function liveProof(dom, exactHost) {
    const hit = live.get(dom);
    if (hit && now() - hit.at < LIVE_MS) return exactHost || hit.method === "dns";
    const r = await verify(dom);
    if (r.ok) live.set(dom, { at: now(), method: r.method }); else live.delete(dom);
    return !!r.ok && (exactHost || r.method === "dns");
  }

  // May an active scan touch `target`? -> { allow, scope?, domain?, reason?, howTo? }
  async function check(target) {
    const raw = String(target || "").trim();
    // Anything that is not a URL and ends in /<bits> is a range (nmap reads example.com/24 as the
    // 256 addresses around example.com's): allowed only when every address in it is on this
    // machine. hostOf would otherwise drop the "/24" as a path.
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) && /\/\d+$/.test(raw)) return rangeOnThisMachine(raw, interfaces()) === true ? { allow: true, scope: "this-machine" } : { allow: false, reason: RANGE_REFUSED };
    const host = hostOf(raw);
    if (!host) return { allow: false, reason: "No target given." };
    if (isThisMachine(host, interfaces())) return { allow: true, scope: "this-machine" };
    if (isIp(host)) return { allow: false, reason: host + " is an IP address that is not this machine. A domain that points at an address does not prove you own the address, so only this machine's addresses can be scanned by IP. Verify the domain and scan it by name." };
    const d = store.load();
    if (!isDomain(host)) return { allow: false, reason: "\"" + host + "\" is not a public domain name, so its ownership cannot be proven." };
    // The host itself, then each parent the user verified, nearest first; each is checked live.
    const labels = host.split(".");
    for (let i = 0; i < labels.length - 1; i++) {
      const dom = labels.slice(i).join(".");
      if (d.verified[dom] && await liveProof(dom, i === 0)) return { allow: true, scope: "verified", domain: dom };
    }
    const howTo = tokenFor(host);
    return { allow: false, reason: "You have not proven that you own " + host + ".", howTo };
  }

  function list() {
    const d = store.load();
    return Object.keys(d.verified).sort().map((dom) => ({ domain: dom, method: d.verified[dom].method, at: d.verified[dom].at, current: fresh(d.verified[dom]) }));
  }
  function remove(domainRaw) {
    const dom = hostOf(domainRaw), d = store.load();
    const had = !!(d.verified[dom] || d.tokens[dom]);
    delete d.verified[dom]; delete d.tokens[dom];
    store.save(d);
    return { ok: had };
  }

  return { tokenFor, verify, check, list, remove };
}

// Human-readable steps for a refusal.
function instructions(howTo) {
  if (!howTo || !howTo.ok) return "";
  return [
    "Prove you own " + howTo.domain + " in one of two ways, then verify:",
    "  1. DNS (covers every subdomain): add a TXT record",
    "       name:  " + howTo.dns.name,
    "       value: " + howTo.dns.value,
    "  2. File (this host only): publish " + howTo.file.url,
    "       containing the line: " + howTo.file.content,
  ].join("\n");
}

// GET over HTTPS with certificate checks on, no redirects, 8 s timeout, 4 KB cap.
function defaultFetchText(url) {
  return new Promise((resolve) => {
    let req;
    try {
      req = require("https").get(url, { timeout: 8000, headers: { "user-agent": "darknode-verify" } }, (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (c) => { body += c; if (body.length > 4096) { body = body.slice(0, 4096); res.destroy(); } });
        res.on("end", () => resolve({ status: res.statusCode, body }));
        res.on("close", () => resolve({ status: res.statusCode, body }));
      });
      req.on("timeout", () => { req.destroy(); resolve({ status: 0, body: "" }); });
      req.on("error", () => resolve({ status: 0, body: "" }));
    } catch (_) { resolve({ status: 0, body: "" }); }
  });
}

module.exports = { createOwnership, instructions, hostOf, isThisMachine, rangeOnThisMachine, memoryStore, PREFIX, WELL_KNOWN, VALID_DAYS, LIVE_MS };
