"use strict";
// Darknode scope enforcement glue.
//
// Holds the ownership checker (lib/ownership.js, store <userData>/ownership.json in
// the app), logs every gate decision into the hash-chained, tamper-evident audit
// trail (<cwd>/.nexus/audit.jsonl via lib/policy auditLog), and exposes
// enforce(kind, target) for the IPC handlers to call immediately before an action.
// Proofs are added only through the ownership verify path (a real DNS record or
// file); the enforce() path never writes one, so no tool result or model output
// can grant itself access.
//
// Verified by test/scope/enforce.test.mjs.

const { authorize } = require("./authz");
const { auditLog } = require("../policy");

class ScopeEnforcer {
  // opts.ownership: a createOwnership() instance (injected so tests need no network)
  constructor(cwd, opts) { this.cwd = cwd; this.ownership = (opts && opts.ownership) || null; }

  // Non-logging check for UI hints. The real gate is enforce(), inside the handler.
  preview(kind, target) { return authorize({ kind, target }, this.ownership); }

  // The execution-layer gate. Logs the decision and returns { allowed, reason, howTo }.
  async enforce(kind, target) {
    const d = await authorize({ kind, target }, this.ownership);
    try {
      auditLog(this.cwd, {
        event: "scope.decision", kind, class: d.class, target: d.target,
        decision: d.allowed ? "permitted" : "refused",
        basis: d.allowed ? d.basis : undefined,
        reason: d.allowed ? undefined : d.reason,
      });
    } catch (_) {}
    return d;
  }
}

module.exports = { ScopeEnforcer };
