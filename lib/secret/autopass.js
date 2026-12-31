"use strict";
// Where the Assistant's saved password may be typed (main process, agent:exec).
//
// A prompt is only text, and any program or server can print it. It decides when to look,
// never whether to type. The password is typed only when lib/secret/ttyproc.js finds the
// real program waiting for it:
//   - sudo, su, doas on this computer
//   - ssh, only for a user@host the user listed in Settings. The server comes from that ssh
//     process's own arguments. Key passphrases are never typed.
// Once per command for each of them. If it cannot be checked, nothing is typed.
//
// Verified by test/secret/autopass.test.mjs.

// "a@b, c@d\ne@f" -> ["a@b", ...]; anything that is not user@host is dropped.
const parseHosts = (text) => [...new Set((Array.isArray(text) ? text : String(text || "").split(/[\s,;]+/)).map((x) => String(x).trim().toLowerCase()).filter((x) => /^[\w.-]+@[\w.:-]+$/.test(x)))];

const lastLine = (text) => String(text).replace(/\x1B\[[0-9;?]*[ -\/]*[@-~]/g, "").replace(/\r/g, "\n").split("\n").pop();

// The "user@host" ssh is asking a password for at the end of `text`, or "".
function sshPrompt(text) {
  const l = lastLine(text), m = /^([^\s@()]+@[^\s'()]+)'s password:\s*$/.exec(l) || /^\(([^\s@()]+@[^\s()]+)\)\s.*(?:password|passcode|passphrase).*:\s*$/i.exec(l);
  return m ? m[1].toLowerCase() : "";
}

// Each program's own prompt.
const LOCAL = {
  sudo: /^(?:\[sudo\] password for [^\s:]+|\[sudo: [^\]]+\] Password):\s*$/,
  su: /^Password:\s*$/,
  doas: /^doas \([^)\s]+\) password:\s*$/,
};
const localPrompt = (text) => Object.values(LOCAL).some((re) => re.test(lastLine(text)));

// w is what ttyproc.waiting() found, or null.
function mayType(w, text, hosts) {
  if (!w) return false;
  const who = sshPrompt(text);
  if (w.kind === "ssh") return !!who && w.target === who && parseHosts(hosts).includes(who);
  return !who && Object.hasOwn(LOCAL, w.kind) && LOCAL[w.kind].test(lastLine(text));
}

// Watches one command's output and types the password when it may.
//   waiting() -> Promise   ttyproc.waiting for this command
//   write(text)            types into the command's terminal
// data(chunk) takes output. note() is what the Assistant is told, "" when nothing happened.
function createTyper({ password, hosts, waiting, write, pause = 100 }) {
  let tail = "", busy = false, seen = 0, note = "";
  const typed = new Map(); // "user@host", or "" for this computer -> the process it was typed into
  const look = async () => {
    const who = sshPrompt(tail); if (!who && !(password && localPrompt(tail))) return;
    const at = seen; let w = null;
    // The program prints its prompt just before it starts to wait, so look a few times.
    for (let i = 0; password && i < 10 && !mayType(w, tail, hosts); i++) { if (i) await new Promise((r) => setTimeout(r, pause)); if (seen !== at) return; w = await waiting().catch(() => null); }
    if (seen !== at) return; // more output came, so this was not the end of it
    const text = tail; tail = "";
    const target = who || "this computer";
    if (typed.has(who)) {
      note = w && w.pid === typed.get(who)
        ? "The saved password was typed for " + target + ", and it was refused. Do not try again. The user can correct it in Settings, Autonomy."
        : "The saved password was typed for " + target + " once already, and Darknode types it only once per command. Another password prompt was left unanswered.";
    } else if (mayType(w, text, hosts)) { typed.set(who, w.pid); note = ""; write(password + "\r"); }
    else note = who
      ? "ssh asked for the password of " + who + ". Darknode did not type one. The user can use an SSH key, run this in their own terminal, or (Linux only) allow the saved password for this server in Settings, Autonomy."
      : "Something asked for a password. Darknode did not type the saved one, because it could not confirm that sudo or su itself was waiting for it. The user can run this in their own terminal.";
  };
  return {
    data(d) {
      tail = (tail + d).slice(-400); seen++;
      if (busy) return;
      busy = true;
      (async () => { let s; do { s = seen; await look(); } while (s !== seen); })().catch(() => {}).finally(() => { busy = false; });
    },
    note: () => note,
  };
}

module.exports = { mayType, sshPrompt, parseHosts, createTyper };
