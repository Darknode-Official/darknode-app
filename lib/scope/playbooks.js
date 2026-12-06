"use strict";
// Recon playbooks: chained scans of one target, run by the main process only.
//
// The renderer never sees or builds a playbook command. It asks main to run playbook <id>
// against a target (IPC playbook:run); main accepts the target only when it is a bare host
// (it must equal its own normalized host: no spaces, flags, paths, ports or shell
// characters), calls the scope gate enforce("scan") before anything spawns, and builds the
// command here with every argument shell-quoted. So a playbook runs only against this
// machine, its own VMs and containers, or a verified domain, and a target cannot smuggle
// extra shell into the command.
//
// Verified by test/scope/playbooks.test.mjs.

const { hostOf } = require("../ownership");

// Each step is a pipeline: a list of argv arrays joined by "|". "{target}" inside an argument
// is replaced by the validated host; every argument is then quoted.
const PLAYBOOKS = [
  { id: "quick", name: "Quick recon", desc: "Host up + top-100 ports + whois.", steps: [
    ["ping", [["ping", "-c", "3", "{target}"]]],
    ["nmap top ports", [["nmap", "-sV", "--top-ports", "100", "{target}"]]],
    ["whois", [["whois", "{target}"]]],
  ] },
  { id: "fullport", name: "Full port scan", desc: "All 65535 ports, versions + default scripts.", steps: [
    ["nmap full", [["nmap", "-sV", "-sC", "-p-", "-T4", "{target}"]]],
  ] },
  { id: "web", name: "Web checks", desc: "Fingerprint, WAF, known-issue templates, directory discovery, server checks.", steps: [
    ["whatweb", [["whatweb", "https://{target}"]]],
    ["wafw00f", [["wafw00f", "https://{target}"]]],
    ["nuclei", [["nuclei", "-u", "https://{target}", "-silent"]]],
    ["gobuster", [["gobuster", "dir", "-u", "https://{target}", "-w", "/usr/share/wordlists/dirb/common.txt", "-q"]]],
    ["nikto", [["nikto", "-h", "https://{target}"]]],
  ] },
  { id: "osint", name: "Subdomains", desc: "Passive subdomains + which of them are live.", steps: [
    ["subfinder", [["subfinder", "-d", "{target}", "-silent"]]],
    ["httpx", [["subfinder", "-d", "{target}", "-silent"], ["httpx", "-title", "-status-code", "-silent"]]],
  ] },
];

// POSIX single-quote: the shell passes the text through untouched.
function shq(s) { return "'" + String(s).replace(/'/g, "'\\''") + "'"; }

// The target as a bare host, or null. It must already be its own normalized form.
function playbookTarget(raw) {
  const t = String(raw == null ? "" : raw);
  if (!t || t.length > 253) return null;
  const host = hostOf(t);
  if (!host || t !== host) return null;                         // spaces, scheme, path, port, user@, brackets, upper case, trailing dot
  if (!/^[a-z0-9][a-z0-9.-]*$/.test(host) && !/^[0-9a-f:.]+$/.test(host)) return null; // names and IP literals only
  if (host.startsWith("-") || host.indexOf("..") !== -1) return null;
  return host;
}

// The display list for the UI: ids, names, descriptions and a readable step preview.
function listPlaybooks() {
  return PLAYBOOKS.map((pb) => ({ id: pb.id, name: pb.name, desc: pb.desc,
    preview: pb.steps.map(([, pipe]) => pipe.map((argv) => argv.join(" ")).join(" | ")).join("\n") }));
}

// The shell command for playbook `id` against `target`, or { error }.
function playbookCommand(id, target) {
  const pb = PLAYBOOKS.find((p) => p.id === id);
  if (!pb) return { error: "Unknown playbook." };
  const host = playbookTarget(target);
  if (!host) return { error: "Enter one host name or IP address as the target: no spaces, scheme, port, path or options." };
  const cmd = pb.steps.map(([label, pipe]) =>
    "echo; echo " + shq("===== " + label + " =====") + "; " +
    pipe.map((argv) => argv.map((a) => shq(a.split("{target}").join(host))).join(" ")).join(" | ")
  ).join(" ; ");
  return { id: pb.id, host, cmd };
}

// The main-process step before anything spawns: validate, gate, then hand back the command.
// `enforce(kind, target, meta)` is ScopeEnforcer#enforce; meta labels the scan-log line
// as playbook:<id> (it never affects the decision). Returns { ok:true, id, host, cmd },
// { ok:false, error } for a bad request, or { ok:false, refused: <gate decision> }.
async function preparePlaybook(id, target, enforce) {
  const built = playbookCommand(String(id || ""), target);
  if (built.error) return { ok: false, error: built.error };
  if (typeof enforce !== "function") return { ok: false, error: "The scope gate is unavailable." };
  let g; try { g = await enforce("scan", built.host, { label: "playbook:" + built.id }); } catch (e) { g = { allowed: false, reason: "Scope check failed: " + ((e && e.message) || e) }; }
  if (!g || !g.allowed) return { ok: false, refused: g || { allowed: false, reason: "Not allowed." } };
  return { ok: true, id: built.id, host: built.host, cmd: built.cmd };
}

// The nmap argv for the Assistant's nmap_scan tool and the scanner's deep-scan button, run by
// main with execFile (no shell) after enforce("scan"). TCP connect scan with service versions;
// optional default scripts. No SYN scan, OS detection or other raw-packet options.
// Target: one bare host (as for playbooks) or an IPv4 CIDR (the ownership check allows a range
// only when it is all on this machine).
function nmapArgs(opts) {
  const o = opts || {};
  const raw = String(o.target == null ? "" : o.target);
  const host = playbookTarget(raw) || (/^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(raw) ? raw : null);
  if (!host) return { error: "Give one host name, IP address or IPv4 range as the target: no spaces, scheme, port, path or options." };
  const args = ["-sT", "-Pn", "-sV"];
  if (o.scripts) args.push("-sC");
  if (o.ports != null && String(o.ports) !== "") {
    const ports = String(o.ports);
    if (!/^\d{1,5}(?:-\d{1,5})?(?:,\d{1,5}(?:-\d{1,5})?)*$/.test(ports) || ports.length > 300) return { error: "Ports must look like 22,80,443 or 1-1000." };
    args.push("-p", ports);
  }
  args.push("--", host);
  return { host, args };
}

module.exports = { PLAYBOOKS, listPlaybooks, playbookTarget, playbookCommand, preparePlaybook, nmapArgs, shq };
