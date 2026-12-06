<p align="center">
  <img src="build/icon.png" width="128" height="128" alt="Darknode">
</p>

# Darknode (desktop app)

The Darknode security console — a cross-platform Electron app: an AI assistant, a
QEMU VM runner that boots VMs and OS images (incl. Darknode OS), a native port scanner, DNS/WHOIS/TLS
recon, a code workbench, live terminals, MCP, and enterprise governance.

## Architecture

```
   Renderer  (renderer/app.js — the UI: dashboard, terminal, recon, VMs, ...)
        |
        |  contextBridge  ->  window.darknode   (preload.js — the only exposed surface)
        v
   Main process  (main.js — IPC handlers)
        |
        +-- AI          streaming: Ollama (local) · Claude · OpenAI-compatible
        +-- VM runner   QEMU: create qcow2 disks + boot an ISO (run Darknode OS or any image)
        +-- Recon       scan · dns · whois · tls · subdomains · fuzz
        +-- Dev         git / github · pty terminals · MCP client
        +-- Governance  usage ledger · compliance bundle
        +-- Bridges     Gmail OAuth (config-based) · net:get (SSRF-guarded fetch)
        v
   OS + network  (sandboxed through the main process; the renderer never touches them directly)
```

Security boundary: the renderer has no Node access. Everything privileged goes
through `preload.js`'s `contextBridge` to typed IPC handlers in `main.js`, where
inputs are validated (e.g. `net:get` blocks loopback/link-local/private hosts).

## Project Structure

```
darknode-app/
├── main.js                    # Electron main: all IPC handlers (AI, VM, recon, git, pty, MCP)
├── preload.js                 # contextBridge — the window.darknode API surface
├── renderer/
│   └── app.js                 # UI: the section router + all views
├── lib/                       # main-process modules (anthropic, governance, ...)
├── oauth.config.example.json  # template for Gmail OAuth (real oauth.config.json is gitignored)
├── package.json
└── README.md
```

## Configuration

Native Gmail OAuth loads its client id/secret from `oauth.config.json` (gitignored)
or the `DARKNODE_GMAIL_CLIENT_ID` / `DARKNODE_GMAIL_CLIENT_SECRET` env vars — **no
credentials in source**. Copy the template to start:

```
cp oauth.config.example.json oauth.config.json   # then fill in your Desktop client
```

## Installation

```
git clone https://github.com/Darknode-Official/darknode-app
cd darknode-app && npm install
npm start                      # run in development
npm run build                  # package (.deb / AppImage / .exe)
npm test                       # run the unit/native-path/security test suite
```

## Status

Active. The VM runner creates qcow2 disks and boots VMs from a chosen ISO directly
from the app (including the Darknode OS image built by the darknode-os-distro repo).
It runs and boots VMs; it does not itself build an OS — that lives in darknode-os-distro/core.

## What works offline vs online

The brief and repo metadata have described this app as "offline-first"; to be
exact about what that means (measured 2026-10-04):

- **Works with no network:** the 73 in-app offline tools (`renderer/webtools-native.js`
  — hashing, encoding, ciphers, generators, net math), file forensics, encode/decode,
  notes, reference libraries, and any locally-installed CLI tool run from the Terminal. Local AI via **Ollama** runs on-device. There is no sign-in gate, so a
  network-isolated launch reaches full local capability.
- **Needs network:** the hosted AI engines (Claude, OpenAI-compatible, the Darknode
  proxy), the update check (GitHub Releases), CVE/threat lookups, live recon that
  contacts real hosts (DNS/WHOIS/TLS/subdomains/scan/fuzz against a remote target),
  and the "Web tools" grid (which opens the darknode.ai catalog in the system browser).

Tool-count note: the app ships **73** offline in-app tools (the CLI-tool launcher
was removed 2026-12-04 when the app became defensive-only), and mirrors **802** darknode.ai Toolbox tiles (external links). The
older "164+ tools" figure is not reproducible against this tree; use the measured
numbers above.

## Scans need proof of ownership

Darknode is for defending systems you own or are authorized to protect.

Port scans, directory fuzzing, recon playbooks and nmap run against this machine, its own
VMs and containers, or a domain you have verified in Settings (a DNS TXT record or a
`/.well-known/darknode-verify.txt` file). Single passive requests (a TLS certificate,
one HTTP request, a DNS or WHOIS lookup) stay open. See `docs/SCOPE-ENFORCEMENT.md`.

What this does and does not do:

- The app refuses to point its own scanners at a target you have not proven you own,
  and records every scan it runs, allowed or refused, as one JSON line in
  `scan-log.jsonl` in the app's data folder (Electron `userData`, the same folder as
  `ownership.json`). Settings > Verified domains lists the newest entries and the
  exact path. Format: `docs/SCOPE-ENFORCEMENT.md`.
- It cannot stop you running other programs, scripts or AI agents on your computer,
  and you remain responsible for those. The gate keeps Darknode from being the attack
  tool; it is not a sandbox for the rest of the machine.
- Single header requests and certificate checks are ordinary web traffic and are not
  gated. They stay one request per call.

## Planning documents

`EXPANSION-PLAN.md` and `BUILDLOG.md` are **planning / historical** records, not a
description of the current shipped state. Treat the capability matrix
(`docs/CAPABILITY-PARITY.md`) and the per-item docs under `docs/` as the current
ground truth.

## Security

The app runs local tools, VMs, and shells. The renderer is sandboxed from the OS;
all privileged actions cross a validated IPC boundary (see
`docs/SECURITY-ELECTRON-AUDIT.md`). Never commit `oauth.config.json`.

## License

See `LICENSE`.
