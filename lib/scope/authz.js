"use strict";
// Darknode scope gate: proof of ownership for active probes.
//
// An active probe (a port scan, a directory fuzz, a subdomain brute force, or any
// other probe that sends many requests to a target) runs only against this machine,
// its own VMs and containers, or a host the user has proven they own (lib/ownership.js:
// a DNS TXT record or a /.well-known file). A box the user ticks is not proof, so
// there are no self-attested authorization records any more.
//
// A single passive request stays open, the same as the website's free domain check:
// reading a TLS certificate, one HTTP request for headers, a DNS or WHOIS lookup, a
// Certificate Transparency query.
//
// This module is the pure decision. lib/scope/enforce.js calls it from the IPC
// handlers immediately before the action, never from the UI. It reads only the
// action's kind and target plus the ownership checker: no other field on the
// action (override, because, authorizedBy...) can grant anything, and nothing the
// executor or a model produces can create a proof.
//
// Verified by test/scope/authz.test.mjs.

// Kind -> activity class. Unknown kinds fail closed as "active". Null prototype so a
// kind such as "constructor" or "__proto__" does not resolve to an inherited member.
const ACTIVITY = Object.assign(Object.create(null), {
  scan: "active", fuzz: "active", "subdomain-brute": "active", bruteforce: "active", crawl: "active",
  tls: "passive", http: "passive", subdomains: "passive", dns: "passive", whois: "passive", cve: "passive", netget: "passive",
  review: "review",
});
function classifyActivity(kind) {
  return ACTIVITY[String(kind || "").toLowerCase()] || "active";
}

// The decision. `ownership` is an object with check(target) -> { allow, scope?, domain?, reason?, howTo? }
// (lib/ownership.js createOwnership()). Returns { allowed, class, target, basis?, reason?, howTo? }.
async function authorize(action, ownership) {
  const cls = classifyActivity(action && action.kind);
  const target = String((action && action.target) || "").trim();
  if (cls !== "active") return { allowed: true, class: cls, target, basis: "passive" };
  if (!target) return { allowed: false, class: cls, target, reason: "No target given." };
  if (!ownership || typeof ownership.check !== "function") return { allowed: false, class: cls, target, reason: "Ownership checks are unavailable, so active probes are refused." };
  let r;
  try { r = await ownership.check(target); } catch (e) { r = { allow: false, reason: "Ownership check failed: " + ((e && e.message) || e) }; }
  if (r && r.allow) return { allowed: true, class: cls, target, basis: r.scope === "verified" ? "verified:" + r.domain : "this-machine" };
  return { allowed: false, class: cls, target, reason: (r && r.reason) || "Not allowed.", howTo: r && r.howTo };
}

module.exports = { classifyActivity, authorize, ACTIVITY };
