"use strict";
// Darknode scope enforcement glue.
//
// Holds the ownership checker (lib/ownership.js, store <userData>/ownership.json in
// the app), logs every gate decision into the hash-chained, tamper-evident audit
// trail (<cwd>/.nexus/audit.jsonl via lib/policy auditLog), and exposes
// enforce(kind, target, meta) for the IPC handlers to call immediately before an action.
// Every active-probe decision (a scan, allowed or refused) also goes to the plain scan log
// (lib/scope/scanlog.js, <userData>/scan-log.jsonl in the app). `meta` only labels that
// line ({ label, source, ports }); it is never read by the decision, and a scan-log
// failure cannot throw, delay the gate or change what it returns.
// Proofs are added only through the ownership verify path (a real DNS record or
// file); the enforce() path never writes one, so no tool result or model output
// can grant itself access.
//
// Verified by test/scope/enforce.test.mjs.

const { authorize } = require("./authz");
const { auditLog } = require("../policy");

class ScopeEnforcer {
  // opts.ownership: a createOwnership() instance (injected so tests need no network)
  // opts.scanLog: a createScanLog() instance (optional)
  constructor(cwd, opts) { this.cwd = cwd; this.ownership = (opts && opts.ownership) || null; this.scanLog = (opts && opts.scanLog) || null; }

  // Non-logging check for UI hints. The real gate is enforce(), inside the handler.
  preview(kind, target) { return authorize({ kind, target }, this.ownership); }

  // The execution-layer gate. Logs the decision and returns { allowed, reason, howTo }.
  async enforce(kind, target, meta) {
    const d = await authorize({ kind, target }, this.ownership);
    try {
      auditLog(this.cwd, {
        event: "scope.decision", kind, class: d.class, target: d.target,
        decision: d.allowed ? "permitted" : "refused",
        basis: d.allowed ? d.basis : undefined,
        reason: d.allowed ? undefined : d.reason,
      });
    } catch (_) {}
    if (d.class === "active") this._logScan(kind, d, meta);
    return d;
  }

  // One scan-log line per active decision. Not awaited; every failure is swallowed.
  _logScan(kind, d, meta) {
    try {
      const log = this.scanLog;
      if (!log || typeof log.append !== "function") return;
      const m = meta && typeof meta === "object" ? meta : {};
      const p = log.append({ kind: m.label || kind, target: d.target, allowed: d.allowed, basis: d.basis, reason: d.reason, source: m.source, ports: m.ports });
      if (p && typeof p.then === "function") p.then(null, () => {});
    } catch (_) {}
  }
}

module.exports = { ScopeEnforcer };
