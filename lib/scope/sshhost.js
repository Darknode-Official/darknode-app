"use strict";
// SSH host keys for the Assistant's shell commands (main process).
//
// A host key proves which server you reached. The Assistant used to answer "yes" to
// every new one. Now the person decides:
//   - first connection: the app shows the server and its key fingerprint and asks. Only
//     "Trust and connect" sends "yes"; ssh then remembers the key itself (known_hosts).
//   - the key changed since: the command is stopped, whatever the ssh settings say, and
//     the app shows a warning.
//   - a command that switches the check off, gives ssh another settings file (-F, which can
//     switch it off out of sight), or edits the remembered keys, is refused.
//
// Everything is read from ssh's own output, so scp, sftp, git and rsync over ssh are
// covered too. It is a guard, not a sandbox. docs/SCOPE-ENFORCEMENT.md lists what still
// gets around it.
//
// Verified by test/scope/sshhost.test.mjs.

const OFF = "this command turns off SSH's server check. Run it without that option, so the user can check the server's fingerprint.";
const EDIT = "this command changes the SSH server keys this computer remembers. If a server's key really changed, the user must remove the old one themselves.";

const FILE = "this command gives SSH its own settings file (-F), which can turn off the server check. Run it without -F.";

// The words of each simple command, with quotes and redirections taken out. `win` keeps
// backslashes, which are part of a path on Windows.
function commands(text, win) {
  const out = []; let words = [], w = null, q = "", skip = false;
  const word = () => { if (w !== null) { if (skip) skip = false; else words.push(w); } w = null; };
  const end = () => { word(); skip = false; if (words.length) out.push(words); words = []; };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === q) q = ""; else if (c === "\\" && q === '"' && !win && /["\\$`]/.test(text[i + 1] || "")) w += text[++i]; else w += c; }
    else if (c === "'" || c === '"') { q = c; w = (w || "").replace(/\$$/, ""); }
    else if (c === "\\" && !win) { if (text[++i] !== "\n") w = (w || "") + (text[i] || ""); }
    else if (c === ">" || c === "<" || (c === "&" && text[i + 1] === ">")) { if (/^\d+$/.test(w || "")) w = null; word(); while (/[<>&|]/.test(text[i + 1] || "")) i++; skip = true; }
    else if (/[;|&()`\n]/.test(c)) end();
    else if (/\s/.test(c)) word();
    else w = (w || "") + c;
  }
  end(); return out;
}

const PROGRAM = /(?:^(?:-[a-zA-Z])?|[^\w.-])(ssh|scp|sftp)(?:\.exe)?$/i;
const TAKES_VALUE = { ssh: "bceilmopBDEFIJLOPQRSwW", scp: "cDFiJlMoPSX", sftp: "bBcDFiJloPRsSX" };
// Do these arguments have -F? ssh's own end where the command for the server starts.
function passesF(args, program) {
  for (let i = 0, plainWords = 0; i < args.length; i++) {
    const a = args[i];
    if (!/^-./.test(a)) { if (program === "ssh" && !a.startsWith("$") && ++plainWords === 2) return false; continue; }
    for (let j = 1; j < a.length; j++) { if (a[j] === "F") return true; if (TAKES_VALUE[program].includes(a[j])) { if (j === a.length - 1) i++; break; } }
  }
  return false;
}
function settingsFile(text, win) {
  return commands(text, win).some((words) => words.some((w, i) => {
    const p = PROGRAM.exec(w);
    if (p && !/^(?:[ef]?grep|ls|tail|journalctl)$/.test(words[0]) && passesF(words.slice(i + 1), p[1].toLowerCase())) return true;
    const git = /(?:git_ssh_command|sshcommand)\s*=\s*([\s\S]+)$/i.exec(w), value = git ? git[1] : /sshcommand$/i.test(words[i - 1] || "") ? w : "";
    if (value && commands(value, win).some((v) => passesF(v.slice(1), "sftp"))) return true;
    return /\s/.test(w) && w.length < text.length && settingsFile(w, win); // sh -c "...", rsync -e "..."
  }));
}

// Why a command may not run, or "".
function sshBypass(command) {
  const c = String(command || "");
  if (/stricthostkeychecking[\s=:"'\\]+(?:no|off|false|accept-new)\b/i.test(c)) return OFF;
  if (/(?:user|global)knownhostsfile|knownhostscommand|verifyhostkeydns|nohostauthenticationforlocalhost|\bSSH_ASKPASS/i.test(c)) return OFF;
  if (settingsFile(c, false) || settingsFile(c, true)) return FILE;
  if (/\bssh-keygen\b[^|;&\n]*\s-[a-zA-Z]*R/.test(c)) return EDIT;
  if (/known_hosts/.test(c) && /[>]|\b(?:tee|rm|mv|cp|dd|ln|truncate|shred|unlink|install|python3?|perl|ruby|node)\b|\bsed\b[^|;&]*\s-[a-zA-Z]*i/.test(c.replace(/\d?>\s*(?:\/dev\/null|&\d)/g, ""))) return EDIT;
  return "";
}

// The same rules for a file the app is asked to write.
function sshFileBypass(file, data) {
  const f = String(file || "").replace(/\\/g, "/");
  if (/(?:^|\/)known_hosts[^/]*$/.test(f)) return EDIT;
  return /(?:^|\/)(?:\.ssh\/|\.gitconfig$|\.?git\/config(?:\.worktree)?$)/.test(f) ? sshBypass(data) : "";
}

const plain = (s) => String(s).replace(/\x1B\[[0-9;?]*[ -\/]*[@-~]/g, "").replace(/\r/g, "");

// What ssh is saying at the end of `text`:
//   { kind: "new", host, type, fingerprint, otherKeys }  it waits for yes or no
//   { kind: "changed", host, type, fingerprint }         the key is not the remembered one
//   { kind: "unclear" }                                  it asks, but not in a form read here
//   null                                                 nothing about host keys
function readHostKey(text) {
  const t = plain(text);
  const bad = Math.max(t.lastIndexOf("REMOTE HOST IDENTIFICATION HAS CHANGED"), t.search(/host key for .+ differs from the key for the IP address/i));
  if (bad >= 0) {
    const s = t.slice(bad), key = /fingerprint for the (\S+) key sent by the remote host is\s+(\S+?)\.?\s/.exec(s), host = /host key for '?(.+?)'? (?:has changed|differs from)/i.exec(s) || /-R '?([^'\s]+)/.exec(s);
    return { kind: "changed", host: host ? host[1] : "", type: key ? key[1] : "", fingerprint: key ? key[2] : "" };
  }
  if (!/continue connecting\s*\(yes\/no(?:\/\[fingerprint\])?\)\?\s*$/i.test(t)) return null;
  const s = t.slice(Math.max(0, t.lastIndexOf("The authenticity of host")));
  const host = /^The authenticity of host '([^\n]+)' can't be established/.exec(s), key = /\n(\S+) key fingerprint is (\S+?)\.?\n/.exec(s);
  if (!host || !key) return { kind: "unclear" };
  return { kind: "new", host: host[1], type: key[1], fingerprint: key[2], otherKeys: /keys of different type are already known/i.test(s) };
}

// Watches one command's output.
//   ask(info) -> Promise<boolean>   the user's answer for a new key
//   write(text)                     types into the command's terminal
//   stop()                          kills the command at once
//   waiting(on)                     true while the user is deciding (pauses the time limit)
// data(chunk) takes output. note() is what the Assistant is told, "" when nothing happened.
// changed() is the changed key, for the warning, or null.
function createHostKeyGuard({ ask, write, stop, waiting }) {
  let tail = "", asking = false, bad = false, note = "";
  return {
    data(d) {
      tail = (tail + d).slice(-6000);
      if (bad || asking) return;
      const k = readHostKey(tail); if (!k) return;
      if (k.kind === "changed") { bad = true; stop(); return; }
      if (k.kind === "unclear") { tail = ""; note = "ssh asked about a server key in a form Darknode could not read, so it was not trusted."; write("no\r"); return; }
      asking = true; waiting(true);
      Promise.resolve().then(() => ask(k)).catch(() => false).then((yes) => {
        asking = false; tail = ""; waiting(false);
        if (yes !== true) note = "The user did not trust the SSH key of " + k.host + " (" + k.type + " " + k.fingerprint + "). Do not try to connect to it again unless the user asks.";
        write(yes === true ? "yes\r" : "no\r");
      });
    },
    changed: () => (bad ? readHostKey(tail) : null),
    note: () => { const k = bad && readHostKey(tail); return k ? "Darknode blocked this connection: the SSH key of " + (k.host || "the server") + " is not the one this computer remembers" + (k.fingerprint ? " (it now sends " + k.type + " " + k.fingerprint + ")" : "") + ". Someone may be intercepting the connection. The user has been warned. Do not work around this." : note; },
  };
}

// The two dialogs, for Electron's dialog.showMessageBox. The safe button is the default.
const KEY_FILES = { ED25519: "ed25519", ECDSA: "ecdsa", RSA: "rsa" };
const askDialog = (k) => ({
  type: "warning", title: "Darknode", buttons: ["Cancel", "Trust and connect"], defaultId: 0, cancelId: 0, noLink: true,
  message: "Connect to this SSH server for the first time?",
  detail: "Server: " + k.host + "\nKey type: " + k.type + "\nFingerprint: " + k.fingerprint + "\n\n"
    + (k.otherKeys ? "This computer already remembers a different kind of key for this server. If you did not expect that, cancel.\n\n" : "")
    + "The Assistant wants to connect. Check that the fingerprint matches the one from the server's owner. To see it on the server itself, run:\nssh-keygen -lf /etc/ssh/ssh_host_" + (KEY_FILES[k.type] || "ed25519") + "_key.pub\n\nIf it does not match, someone may be intercepting the connection.",
});
const changedDialog = (k) => ({
  type: "error", title: "Darknode", buttons: ["OK"], defaultId: 0, noLink: true,
  message: "Connection blocked: this SSH server's key has changed",
  detail: (k.host ? "Server: " + k.host + "\n" : "") + (k.fingerprint ? "New key: " + k.type + " " + k.fingerprint + "\n" : "")
    + "\nSomeone may be intercepting the connection, or the server was reinstalled. Ask the server's owner before you connect again."
    + (/^[\w.:%[\]-]+$/.test(k.host) ? "\n\nIf the change is expected, remove the old key yourself in a terminal:\nssh-keygen -R \"" + k.host + "\"" : ""), // only a plain name goes into a command to copy
});

module.exports = { sshBypass, sshFileBypass, readHostKey, createHostKeyGuard, askDialog, changedDialog };
