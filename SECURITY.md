# Scope, ethics, and responsible use

Darknode packages defensive security tooling — workstation audits, forensics,
port scanning and recon checks of your own assets, and reference links — into one
console. It ships no exploit, payload or password-attack tooling, and its active
scans (port scan, directory fuzz, recon playbooks) run only against this machine,
its own VMs and containers, or a domain you have proven you own (a DNS TXT record
or a file on the site; see Settings > Verified domains). It is for defending systems
you own or are authorized to protect.

## What the app enforces, and what it cannot

- The app refuses to point its own scanners at a target you have not proven you own,
  and records every scan it runs, allowed or refused, in `scan-log.jsonl` in its data
  folder (the path is shown in Settings > Verified domains).
- It cannot stop you running other programs, scripts or AI agents on your computer.
  You remain responsible for those.
- Single header requests and certificate checks are ordinary web traffic and are not
  gated.

## The one hard rule

**Only use Darknode against systems you own or have explicit, written permission
to test.** Unauthorized scanning, exploitation, or access is illegal in most
places and can cause real harm.

## Ground rules

- **Authorization first.** Prove ownership in the app, and hold written permission,
  before any active testing.
- **Stay in scope.** Touch only the hosts, ports, and applications you were
  authorized to test.
- **Minimize impact.** Prefer non-destructive techniques. No denial-of-service, no
  data destruction.
- **Protect what you find.** Handle credentials, PII, and findings securely; report
  and delete responsibly.
- **Know the law.** You are responsible for complying with the laws that apply to
  you and your target.

## No target? Practice legally

Use purpose-built labs instead of live systems:
[TryHackMe](https://tryhackme.com/) · [CyberDefenders](https://cyberdefenders.org/) ·
[PortSwigger Web Security Academy](https://portswigger.net/web-security) ·
[OWASP](https://owasp.org/)

## Reporting a problem

Found a security issue in Darknode itself? Contact the maintainer privately rather
than filing a public issue with exploit details.

---

*This is an independent project, provided as-is with no warranty. The author is not responsible for misuse. Use it to
learn, to defend, and to test only what you are allowed to test.*
