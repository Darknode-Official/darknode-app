"use strict";
// Darknode scope gate for the Assistant's shell commands (main process).
//
// The Assistant's run_command tool reaches the main process as agent:exec. The renderer
// asks before a call that names a host nobody proved they own, but a check in the
// renderer is only as strong as the renderer. main.js therefore applies the scanner's own
// gate to every agent command before it is spawned: a command that runs a scanning,
// fuzzing or brute-force tool needs every host it names to be this machine or a verified
// domain (lib/ownership.js), and is refused when no host can be read from it.
//
//   activeProbe(command) -> null, or { tool, hosts }
//
// Tool names are matched anywhere in the command (after sudo, a path, a pipe, inside
// sh -c '...'), so a false positive costs a refusal, never a scan. It is a guard, not a
// sandbox: a script file that runs a scanner, or a host built at run time, is not seen,
// and the app's Terms say so.
//
// Verified by test/scope/cmdgate.test.mjs.

const { hostsInText } = require("./hosts");

// Programs whose job is to send many requests to a target: port and service scanners,
// web and directory fuzzers, vulnerability scanners, password guessers, DNS brute force.
const ACTIVE_TOOLS = [
  "nmap", "masscan", "rustscan", "zmap", "unicornscan", "naabu",
  "nikto", "nuclei", "whatweb", "wafw00f", "httpx", "wpscan", "joomscan", "droopescan",
  "gobuster", "ffuf", "feroxbuster", "dirb", "dirbuster", "dirsearch", "wfuzz",
  "sqlmap", "commix", "xsstrike", "dalfox",
  "hydra", "medusa", "ncrack", "patator", "crackmapexec", "netexec", "nxc", "kerbrute",
  "amass", "dnsrecon", "dnsenum", "fierce", "puredns", "shuffledns", "massdns",
  "sslscan", "testssl", "testssl.sh", "sslyze",
  "enum4linux", "enum4linux-ng", "snmpwalk", "onesixtyone", "smbmap",
];
const TOOLS = new Set(ACTIVE_TOOLS);
// Commands that only read, print, search or install: a tool name in their arguments is
// text (grep nmap README.md, which ffuf, apt install nmap), not a run.
const TEXT_CMDS = new Set(("grep egrep fgrep rg ag ack cat bat less more head tail echo printf man info which whereis type " +
  "command-v apt apt-get apt-cache dpkg rpm dnf yum zypper pacman brew snap flatpak pip pip3 pipx npm pnpm yarn cargo go gem " +
  "git ls find locate fd sed awk wc sort uniq cut tr diff file stat vi vim nvim nano code mkdir rm cp mv touch chmod chown ln cd test").split(" "));
// Words that start a command but run the next one (sudo nmap, timeout 60 nmap, python3 dirsearch.py).
const WRAPPERS = new Set(("sudo doas env nohup time timeout nice ionice stdbuf exec xargs proxychains proxychains4 torsocks unbuffer " +
  "watch strace ltrace python python2 python3 perl ruby bash sh zsh dash ksh pwsh powershell").split(" "));
// Single words a scanner takes that are never a host: gobuster/amass modes, netexec and
// hydra protocol names.
const NOT_HOSTS = new Set(("dir dns vhost fuzz s3 gcs tftp enum intel db track viz userenum passwordspray bruteuser bruteforce " +
  "smb ssh winrm ldap mssql rdp ftp ftps wmi vnc nfs telnet smtp smtps pop3 pop3s imap imaps mysql postgres redis snmp " +
  "http-get http-post http-head http-post-form http-get-form https-get https-post https-post-form https-get-form").split(" "));
// Flags whose value is a target. The value after any other flag (-l admin, -w words) is not.
const TARGET_FLAGS = new Set(["-u", "--url", "-url", "-h", "--host", "-host", "--hosts", "-t", "--target", "-target", "--targets", "-d", "--domain", "-domain", "--dc-ip", "-dc-ip", "--rhost", "--rhosts"]);

const unquote = (t) => t.replace(/^[\s'"`]+|[\s'"`,]+$/g, "");
const base = (t) => unquote(t).replace(/^.*[\\/]/, "").replace(/\.(?:py|sh|pl|rb|exe)$/i, "").toLowerCase();
const words = (seg) => seg.split(/\s+/).map(unquote).filter(Boolean);

// The tool a segment runs, or "" when it runs none. A segment run by a text command never
// counts; otherwise any word that names a tool does (sh -c 'nmap ...', docker run .../nmap).
function toolIn(seg) {
  const w = words(seg);
  let i = 0;
  // Skip VAR=value, wrappers, and the flags and numbers a wrapper takes (timeout 60, sudo -u x).
  while (i < w.length && (/^[A-Za-z_]\w*=/.test(w[i]) || WRAPPERS.has(base(w[i])) || (i > 0 && /^-|^\d+[smh]?$/.test(w[i])))) i++;
  if (i < w.length && TEXT_CMDS.has(base(w[i]))) return "";
  for (const t of w.slice(i)) { const b = base(t); if (TOOLS.has(b)) return b; }
  return "";
}

function activeProbe(command) {
  const s = String(command == null ? "" : command);
  let tool = "";
  for (const seg of s.split(/\r?\n|;|\|\|?|&&?|\$\(|`|\(|\)/)) { tool = toolIn(seg); if (tool) break; }
  if (!tool) return null;
  // Hosts the shared finder sees, minus single words that are a mode, a protocol, the tool
  // itself, or the value of a flag that does not take a target.
  const toks = words(s.replace(/[;|&()`]/g, " "));
  const hosts = hostsInText(s, { net: true }).filter((h) => {
    if (base(h) === tool) return false; // the tool's own script name (dirsearch.py)
    if (h.includes(".") || h.includes(":") || /\d/.test(h) || h === "localhost") return true;
    if (NOT_HOSTS.has(h) || TOOLS.has(h)) return false;
    const at = toks.map((t, i) => (t.toLowerCase() === h ? i : -1)).filter((i) => i >= 0);
    if (!at.length) return true;
    return at.some((i) => !(i > 0 && /^-/.test(toks[i - 1]) && !TARGET_FLAGS.has(toks[i - 1].toLowerCase())));
  });
  return { tool, hosts };
}

module.exports = { activeProbe, ACTIVE_TOOLS };
