"use strict";
// Darknode scan log: one JSON line for every scan the app itself runs, allowed or refused.
//
// The scope gate (lib/scope/enforce.js) hands each active-probe decision here: a port scan,
// a directory fuzz, a recon playbook, an nmap run. The app keeps the file at
// <userData>/scan-log.jsonl (mode 600, created on the first scan). One line:
//
//   {"time":"2026-12-05T10:00:00.000Z","kind":"nmap","target":"www.example.com",
//    "decision":"allowed","scope":"verified","domain":"example.com","source":"scanner","ports":"22,80,443"}
//   {"time":"...","kind":"scan","target":"203.0.113.9","decision":"refused","reason":"...","source":"assistant:nmap_scan"}
//
// What it records is what the app ran, not what a user can run outside it: other programs,
// scripts and AI agents on the same computer never pass through here.
//
// Rules:
// - Writing never throws, never delays the gate and never changes its decision: append()
//   queues the write and returns a promise that always resolves.
// - No secrets: a URL target keeps only scheme, host and path (no user:password, query or
//   fragment); text fields are stripped of control characters and length-capped.
// - Capped: past maxLines (5,000) or maxBytes (1 MB) the oldest lines are dropped so the
//   file keeps the newest ~80%.
//
// Verified by test/scope/scanlog.test.mjs.

const nodeFs = require("fs");
const nodePath = require("path");

const MAX_LINES = 5000;
const MAX_BYTES = 1024 * 1024;

const clean = (v, max) => String(v == null ? "" : v).replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, max);
const word = (v, max) => { const s = clean(v, max); return /^[A-Za-z][\w:.-]*$/.test(s) ? s : ""; };

// A target with nothing secret in it: URL credentials, query and fragment are dropped.
function safeTarget(t) {
  const s = clean(t, 2000);
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
    try { const u = new URL(s); return clean(u.protocol + "//" + u.host + u.pathname, 300); } catch (_) {}
    return clean(s.replace(/^([a-z][a-z0-9+.-]*:\/\/)[^/]*@/i, "$1").split(/[?#]/)[0], 300);
  }
  return clean(s.replace(/^[^/\s]*@/, "").split(/[?#]/)[0], 300);
}

// Ports as short text: an array of numbers becomes ranges ("1-1024,3306"), a string is kept
// only if it looks like a port list. Anything else is left out.
function portsText(p) {
  if (Array.isArray(p)) {
    const ns = [...new Set(p.map(Number).filter((n) => Number.isInteger(n) && n > 0 && n < 65536))].sort((a, b) => a - b);
    if (!ns.length) return "";
    const parts = [];
    for (let i = 0; i < ns.length; i++) {
      let j = i; while (j + 1 < ns.length && ns[j + 1] === ns[j] + 1) j++;
      parts.push(j > i ? ns[i] + "-" + ns[j] : String(ns[i])); i = j;
    }
    const s = parts.join(",");
    return s.length > 200 ? s.slice(0, 200).replace(/,[^,]*$/, "") + ",... (" + ns.length + " ports)" : s;
  }
  const s = clean(p, 300);
  return /^\d[\d,-]*$/.test(s) ? s : "";
}

// The line for one gate decision. `d` = { kind, target, allowed, basis?, reason?, source?, ports? }.
function entryFor(d, now) {
  const e = { time: new Date(now()).toISOString(), kind: word(d.kind, 64) || "scan", target: safeTarget(d.target), decision: d.allowed ? "allowed" : "refused" };
  if (d.allowed) {
    const b = String(d.basis || "");
    if (b.startsWith("verified:")) { e.scope = "verified"; e.domain = clean(b.slice(9), 253); }
    else e.scope = clean(b, 40) || "unknown";
  } else e.reason = clean(d.reason, 300) || "Not allowed.";
  e.source = word(d.source, 64) || "unknown";
  const ports = portsText(d.ports);
  if (ports) e.ports = ports;
  return e;
}

// opts: { file, maxLines?, maxBytes?, fs?, now? } (fs and now injectable for tests)
function createScanLog(opts) {
  const o = opts || {};
  const file = o.file;
  const fsp = (o.fs || nodeFs).promises;
  const maxLines = o.maxLines || MAX_LINES, maxBytes = o.maxBytes || MAX_BYTES;
  const now = o.now || Date.now;
  let queue = Promise.resolve();
  let lines = null, bytes = 0; // known size of the file; null = read it again first

  async function size() {
    try {
      const txt = await fsp.readFile(file, "utf8");
      lines = txt.split("\n").filter(Boolean).length; bytes = Buffer.byteLength(txt);
      try { await fsp.chmod(file, 0o600); } catch (_) {}
    } catch (e) {
      if (!e || e.code !== "ENOENT") throw e;
      lines = 0; bytes = 0;
    }
  }

  // Keep the newest lines that fit in 80% of both caps, leaving room for `incoming` bytes.
  async function trim(incoming) {
    const all = (await fsp.readFile(file, "utf8")).split("\n").filter(Boolean);
    const keepLines = Math.floor(maxLines * 0.8) - 1, keepBytes = Math.floor(maxBytes * 0.8) - incoming;
    const kept = []; let b = 0;
    for (let i = all.length - 1; i >= 0 && kept.length < keepLines; i--) {
      const n = Buffer.byteLength(all[i]) + 1;
      if (b + n > keepBytes) break;
      kept.push(all[i]); b += n;
    }
    kept.reverse();
    const tmp = file + ".tmp";
    await fsp.writeFile(tmp, kept.length ? kept.join("\n") + "\n" : "", { mode: 0o600 });
    await fsp.rename(tmp, file);
    lines = kept.length; bytes = b;
  }

  async function write(line) {
    if (!file) return;
    await fsp.mkdir(nodePath.dirname(file), { recursive: true });
    if (lines === null) await size();
    const n = Buffer.byteLength(line);
    if (lines + 1 > maxLines || bytes + n > maxBytes) await trim(n);
    await fsp.appendFile(file, line, { mode: 0o600 });
    lines++; bytes += n;
  }

  // Queue one decision. Resolves true when written, false when it was not; never rejects.
  function append(d) {
    let line;
    try { line = JSON.stringify(entryFor(d || {}, now)) + "\n"; } catch (_) { return Promise.resolve(false); }
    const p = queue.then(() => write(line)).then(() => true, () => { lines = null; return false; });
    queue = p;
    return p;
  }

  // The newest `n` entries, newest first. Never throws; [] when there is no log yet.
  async function recent(n) {
    const want = Math.max(1, Math.min(Number(n) || 50, 500));
    try { await queue; } catch (_) {}
    let txt; try { txt = await fsp.readFile(file, "utf8"); } catch (_) { return []; }
    const out = [];
    const all = txt.split("\n").filter(Boolean);
    for (let i = all.length - 1; i >= 0 && out.length < want; i--) { try { out.push(JSON.parse(all[i])); } catch (_) {} }
    return out;
  }

  return { file, append, recent, flush: () => queue };
}

module.exports = { createScanLog, entryFor, safeTarget, portsText, MAX_LINES, MAX_BYTES };
