# Scope enforcement: proof of ownership for active scans

Since 2026-12-04 the desktop app is defensive-only. An active probe, meaning
anything that sends many requests to a target, runs only against:

- this machine (loopback, its own interface addresses),
- its own VMs and containers: the network of a virtual interface (vboxnet,
  docker, virbr and similar), counted only when that network is a private range
  (10/8, 172.16/12, 192.168/16, 100.64/10). A virtual interface that carries a
  public address unlocks only that one address, never its network. IPv6 virtual
  networks (fc00::/7, fe80::/10) are not counted; only the interface's own
  address is,
- a host name under a domain the user has **proven** they own.

Any other IP address is refused, including one that a verified domain resolves
to: a domain pointing at an IP does not prove you own the IP. Scan the verified
name instead.

This replaces the earlier self-attested authorization records (DA-009), where the
user typed an "attesting party" and a time window. A box the user fills in is not
proof, so those records, their IPC (`scope:authorize` / `scope:list` /
`scope:revoke` / `scope:check`) and their overlay are gone.

## Proof

`lib/ownership.js` issues a per-domain token and
accepts either:

1. **DNS TXT** at `_darknode-verify.<domain>` (or on the domain itself) with the
   value `darknode-verify=<token>`. Covers the domain and all its subdomains.
2. **File** at `https://<host>/.well-known/darknode-verify.txt` containing the
   line `darknode-verify=<token>`, answered with 200. Covers that exact host.

The proof is looked up again (the DNS record or the file) before every scan; one
live answer is reused for 10 minutes in the running app. If the record is gone the
target is refused. `<userData>/ownership.json` (mode 600, written only by
`verify()`) only lists the domains you verified and their tokens. It is not proof,
so editing it grants nothing. Ranges are allowed only when the whole range is on
this machine.

## What is gated

| Handler | Kind | Class | Gate |
|---|---|---|---|
| `scan:ports` | `scan` | active | ownership check |
| `fuzz:dirs` | `fuzz` | active | ownership check |
| `playbook:run` | `scan` | active | ownership check before anything spawns |
| `nmap:scan` | `scan` | active | ownership check before nmap runs |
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

## Scan log

Every scan the app itself runs, allowed or refused, is also written as one plain JSON
line to `<userData>/scan-log.jsonl` (`lib/scope/scanlog.js`). It is written from
`ScopeEnforcer#enforce()` for every decision of the active class, so a handler cannot
start a scan without a line. The handlers pass a label and source in `meta`
(`enforce(kind, target, meta)`); `meta` is never read by the decision.

```
{"time":"2026-12-05T10:00:00.000Z","kind":"nmap","target":"www.example.com","decision":"allowed","scope":"verified","domain":"example.com","source":"scanner","ports":"22,80,443"}
{"time":"2026-12-05T10:01:00.000Z","kind":"scan","target":"203.0.113.9","decision":"refused","reason":"...","source":"assistant:nmap_scan"}
```

| Field | Value |
|---|---|
| `time` | ISO 8601, UTC |
| `kind` | `scan` (port scanner), `fuzz`, `playbook:<id>`, `nmap` |
| `target` | host, or for a fuzz the URL with credentials, query and fragment removed |
| `decision` | `allowed` or `refused` |
| `scope` / `domain` | when allowed: `this-machine`, or `verified` plus the proven domain |
| `reason` | when refused: the gate's reason |
| `source` | `scanner`, `fuzzer`, `playbooks`, or `assistant:<tool>` |
| `ports` | when known: the port list as ranges (`22,80-82,443`) |

- The file is created on the first scan with mode 600 and capped at 5,000 lines or
  1 MB; past either cap the oldest lines are dropped and the newest ~80% kept.
- No secrets: text is stripped of control characters and length-capped, URL
  credentials and query strings are dropped, and nothing from the request body,
  headers or tokens is written.
- A logging failure never throws, never delays the gate and never changes its
  decision: the write is queued and not awaited.
- Passive single requests (`tls`, `http`, `subdomains`) are not scans and are not in
  this file; they remain in the audit trail.
- Settings > Verified domains shows the newest 20 entries and the file path through
  the read-only `scanlog:recent` IPC (`scanLogRecent` in the preload). No IPC writes
  or clears the log.

## The limit

The gate keeps Darknode from becoming the attack tool. It cannot stop someone running
their own programs, scripts, aliases or AI agents on their own computer, and the user
remains responsible for those; only scans the app itself runs are gated and logged.
A single header request or certificate check is ordinary web traffic, so those stay
open as long as they stay single requests: `tls:cert` opens one TLS connection per
call (`lib/net/cert.js`), and `http:request` sends one request per call (a redirect
is followed within that call, at most 5 hops, each re-checked by the SSRF guard).

## Playbooks and nmap

Recon playbooks and nmap run in the main process only. The renderer asks
`playbook:run` for playbook `<id>` against a target; it holds no playbook commands
and cannot run one without that handler. `lib/scope/playbooks.js` accepts the
target only when it equals its own normalized host (no spaces, options, scheme,
port, path or shell characters), calls `enforce("scan")`, and only then builds the
command with every argument shell-quoted.

`nmap:scan` serves the Assistant's `nmap_scan` tool and the scanner's deep-scan
button. It validates the target and ports the same way, calls `enforce("scan")`,
then runs nmap with `execFile` (no shell) and fixed options: TCP connect scan,
service versions and, if asked, default scripts. No SYN scan, OS detection or
other raw-packet options. A refusal is final: the Assistant cannot click past it.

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

The Assistant's shell commands (`run_command`, IPC `agent:exec`) also pass the
main-process gate before anything is spawned, so it holds whatever the renderer
does. `lib/scope/cmdgate.js` finds a scanning, fuzzing or brute-force tool in the
command (after `sudo`, a path, a pipe, inside `sh -c`; a tool name that `grep`,
`which` or a package manager only mentions does not count). Every host such a
command names goes through `scope().enforce("scan", ...)` and is logged like a
scanner run; a command that names no readable target (a target list file, a
variable) is refused. The old `run` channel, which spawned a shell for the
renderer and had no caller, is removed.

### SSH host keys

`lib/scope/sshhost.js` watches the output of the Assistant's commands for ssh's
host key messages, so scp, sftp, git and rsync over ssh are covered too.

- **New server:** the main process shows a dialog with the server, key type and
  SHA-256 fingerprint. Cancel is the default. The command's time limit stops while
  the dialog is open. Only "Trust and connect" sends `yes`; ssh saves the key.
- **Changed key:** the command is killed, even if the user's ssh settings would let
  it go on, and a warning names the server and the new fingerprint.
- **Going around it:** a command that turns the check off
  (`StrictHostKeyChecking=no` or `accept-new`, another known_hosts file,
  `SSH_ASKPASS`), gives ssh, scp or sftp a settings file of its own (`-F`, also through
  git's `core.sshCommand` or `GIT_SSH_COMMAND`), or edits the remembered keys (`ssh-keygen -R`, writing to
  `known_hosts`) is refused. So is a file write that does the same.

`-F` is refused even when the file is harmless, and text that only mentions such a
command (`git commit -m "ssh -F ..."`) can be refused too.

It reads the command as written, so these still get around it:

- settings already in `~/.ssh/config` or `/etc/ssh`, or in a file they include. The app
  refuses to write such settings there with its file tool, but a shell command can;
- git settings that are already saved: a repository's own `core.sshCommand`, or `GIT_SSH`
  pointing to a program;
- `-F` inside a script, an alias, a function or a Makefile, or put together at run time
  (a variable, `base64 -d | sh`), and an ssh binary under another name;
- other programs that hand a settings file to ssh: `sshfs -F`, `ssh-copy-id -F`,
  `ansible`, `scp -S`;
- `-o ProxyCommand` and `-o HostKeyAlias`: they change where the connection goes or which
  remembered key is compared, but ssh still checks the key and still asks about a new one;
- `-o PKCS11Provider`, which loads a library into ssh. A command that can do this can run
  that code anyway;
- a script that answers ssh in a terminal of its own (`expect`), and tools that turn the
  check off when they start ssh (`vagrant ssh`).

None of these can get the saved password, because it is never typed for ssh
(`docs/CREDENTIAL-HANDLING.md`). The user's own terminal tabs are not touched: there, ssh
asks as usual.

### Known limits of the command gate

`lib/scope/cmdgate.js` guards the Assistant. It is not a sandbox, and it misses five things:

- **Tools not on its list.** It holds only the programs in `ACTIVE_TOOLS`. This gate does not hold:
  - a scanner under another name, such as a renamed or self-built binary;
  - a tool added to the world after the list was written;
  - a scan written inline, such as a Python or shell loop that opens connections.

  The host guard (`hosts.js`) still asks before a call that names an unverified host.
- **Anything that is not on the command line.** It reads the command as written, so it does not see:
  - a scanner started from a script file, an alias, a shell function, a Makefile or npm script, or another program;
  - a host built at run time (a variable, `$(...)`, base64).

  A listed tool whose target cannot be read is still refused.
- **Where a verified name points.** Proof covers a domain name, not the addresses it resolves to. If a verified name is pointed at an address you do not own, a scan of that name reaches that address.
- **What a tool does on its own.** nmap scripts, nuclei templates and similar plugins can send requests to hosts that the command line does not name. The app's own nmap runs (`nmap:scan`) use fixed options and only nmap's default scripts. In a shell command, nmap also runs:
  - a script file the command names;
  - a bare script name it finds in its own directories, including `~/.nmap/scripts`.
- **The Terminal.** The Terminal section is your own shell, and nothing in it passes this gate. That covers commands you type, commands you start from a Run button, and commands the Deck types there for you to send with Enter. The gate covers only the commands the Assistant runs itself.

## Tests

- `test/ownership/ownership.test.mjs`: the module (DNS, file, expiry, ranges,
  octal and IPv6 range tricks, IP addresses refused even behind a verified domain,
  public virtual networks not unlocked, store permissions).
- `test/scope/playbooks.test.mjs`: playbook target validation, quoting, the gate
  running before any command exists, and the nmap argument builder.
- `test/scope/authz.test.mjs`, `test/scope/enforce.test.mjs`: refused remote target
  with steps, allowed localhost and vboxnet targets, allowed verified domain from an
  injected store, passive kinds open, fail-closed, audit tamper detection, and that
  the self-attestation exports are gone.
- `test/scope/hosts.test.mjs`: host extraction for the agent guard.
- `test/scope/cmdgate.test.mjs`: tools and targets found in agent shell commands.
- `test/scope/scanlog.test.mjs`: allowed and refused scans logged (scan, fuzz,
  playbook, nmap), passive requests not logged, `meta` cannot grant access, no
  secrets in a line, a throwing/rejecting/hanging/unwritable log leaves the decision
  unchanged, line and byte caps, file mode 600.
- `test/net/single-request.test.mjs`: the certificate check is one TLS connection
  per call and the header check one HTTP request per call, in the handlers and the
  Recon buttons.
- `test/scope/wiring.test.mjs`: main/preload/renderer wiring (ownership IPC present,
  old scope IPC and `tool:install` gone, every gated handler awaits the gate,
  playbooks and nmap gated in main before they spawn).
