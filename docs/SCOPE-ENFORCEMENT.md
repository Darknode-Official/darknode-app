# Scope enforcement: proof of ownership for active scans

Since 2026-12-04 the desktop app is defensive-only. An active probe, meaning
anything that sends many requests to a target, runs only against:

- this machine (loopback, its own interface addresses),
- its own VMs and containers (vboxnet, docker, virbr and similar host-only nets),
- a domain the user has **proven** they own, or a public IP that a verified
  domain resolves to.

This replaces the earlier self-attested authorization records (DA-009), where the
user typed an "attesting party" and a time window. A box the user fills in is not
proof, so those records, their IPC (`scope:authorize` / `scope:list` /
`scope:revoke` / `scope:check`) and their overlay are gone.

## Proof

`lib/ownership.js` (shared with the website's copy) issues a per-domain token and
accepts either:

1. **DNS TXT** at `_darknode-verify.<domain>` (or on the domain itself) with the
   value `darknode-verify=<token>`. Covers the domain and all its subdomains.
2. **File** at `https://<host>/.well-known/darknode-verify.txt` containing the
   line `darknode-verify=<token>`, answered with 200. Covers that exact host.

A proof older than 30 days is checked again before it counts; if the record is
gone the target is refused. Ranges are allowed only when the whole range is on
this machine. Proofs live in `<userData>/ownership.json` (mode 600), written only
by `verify()`.

## What is gated

| Handler | Kind | Class | Gate |
|---|---|---|---|
| `scan:ports` | `scan` | active | ownership check |
| `fuzz:dirs` | `fuzz` | active | ownership check |
| recon playbooks (renderer) | n/a | active | ownership check before the terminal opens |
| `tls:cert` | `tls` | passive | open (one certificate read) |
| `http:request` | `http` | passive | open (one request) |
| `subdomains:find` | `subdomains` | passive | open (Certificate Transparency lookup, never touches the target) |

`lib/scope/authz.js` is the pure decision: unknown kinds fail closed as active, and
only the action's kind and target plus the ownership checker are read; no other
field can grant access. `lib/scope/enforce.js` calls it from the IPC handler,
immediately before the action, and logs every decision to the hash-chained audit
trail (`<userData>/.nexus/audit.jsonl`). A refusal returns
`{ ok:false, blocked:true, error, howTo, steps }` so the UI can show the reason and
the record to publish.

## IPC and UI

`ownership:token`, `ownership:verify`, `ownership:list`, `ownership:remove`,
`ownership:check`, exposed in the preload as `ownershipToken` / `ownershipVerify` /
`ownershipList` / `ownershipRemove` / `ownershipCheck` (classic window only; the web
shell does not get them).

- **Settings > Verified domains**: enter a domain, get the TXT record and the file
  (each value with a Copy button), press Verify, see and remove verified domains.
- **Refusal panel**: when the scanner, fuzzer or a playbook is refused, an in-app
  panel (no native dialog) shows the reason, the two ways to prove ownership, and a
  Verify button that re-checks and continues the scan when it passes.

## The AI assistants

Both tool-using assistants (the Assistant and the home Darknode AI chat) run
`lib/scope/hosts.js` over every tool call's arguments to find the hosts it names
(URLs, user@host, IPv4 and IPv6 including ranges and numeric forms, names after a
network command). Any host that is not this machine and not a verified domain
holds the call for the user's approval **in every permission mode**, including
Auto. The guard cannot be switched off. The old comma-separated "in-scope
prefixes" setting and the guardrails toggle are removed.

Limit: this is a guard for an AI agent, not a sandbox. A command that builds a host
name at run time (a script file, base64, an environment variable) is not seen. The
main-process gate still refuses a port scan or fuzz of such a host.

## Tests

- `test/ownership/ownership.test.mjs`: the module (DNS, file, expiry, ranges,
  octal and IPv6 range tricks, store permissions).
- `test/scope/authz.test.mjs`, `test/scope/enforce.test.mjs`: refused remote target
  with steps, allowed localhost and vboxnet targets, allowed verified domain from an
  injected store, passive kinds open, fail-closed, audit tamper detection, and that
  the self-attestation exports are gone.
- `test/scope/hosts.test.mjs`: host extraction for the agent guard.
- `test/scope/wiring.test.mjs`: main/preload/renderer wiring (ownership IPC present,
  old scope IPC and `tool:install` gone, every gated handler awaits the gate).
