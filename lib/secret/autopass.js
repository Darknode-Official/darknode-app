"use strict";
// Where the Assistant's saved password may be typed (main process, agent:exec).
//
// A prompt is only text, and a server can print any text it likes. So "it looks like a
// password prompt" is not enough:
//   - SSH: only at ssh's own "user@host's password:" (or "(user@host) Password:"), only for
//     a user@host the user listed in Settings, only when the command names that host, and
//     once per command. Key passphrases are never typed.
//   - sudo, su, doas on this computer: as before, but never in a command that also runs a
//     program that talks to another machine, because that machine could print the prompt.
//
// Verified by test/secret/autopass.test.mjs.

// Programs that show another machine's text in this terminal, where a command starts: after
// ; | & ( a quote, or a wrapper such as sudo. "systemctl restart ssh" does not run ssh.
const REMOTE = /(?:^|[;&|({`"'\n]|(?:^|\s)(?:sudo|doas|env|time|timeout|nohup|exec|xargs|nice|stdbuf|setsid|then|do|else)(?:\s+(?:-[ughpCTU]\s+\S+|-\S+|\d\S*|\w+=\S*))*\s)\s*(?:\w+=\S*\s+)*(?:[\w.~-]*\/)*(?:ssh|scp|sftp|sshpass|autossh|mosh|rsync|telnet|rlogin|rsh|nc|ncat|netcat|socat|ftp|lftp)(?![\w./-])/i;
const LOCAL = /(?:^|[^\w.-])(?:sudo|su|doas)(?![\w.-])/;
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// "a@b, c@d\ne@f" -> ["a@b", ...]; anything that is not user@host is dropped.
const parseHosts = (text) => [...new Set((Array.isArray(text) ? text : String(text || "").split(/[\s,;]+/)).map((x) => String(x).trim().toLowerCase()).filter((x) => /^[\w.-]+@[\w.:-]+$/.test(x)))];

const lastLine = (text) => String(text).replace(/\x1B\[[0-9;?]*[ -\/]*[@-~]/g, "").replace(/\r/g, "\n").split("\n").pop();

// The "user@host" ssh is asking a password for at the end of `text`, or "".
function sshPrompt(text) {
  const l = lastLine(text), m = /^([^\s@()]+@[^\s'()]+)'s password:\s*$/.exec(l) || /^\(([^\s@()]+@[^\s()]+)\)\s.*(?:password|passcode|passphrase).*:\s*$/i.exec(l);
  return m ? m[1].toLowerCase() : "";
}

function mayType(command, text, hosts) {
  const who = sshPrompt(text), cmd = String(command || "");
  if (who) return parseHosts(hosts).includes(who) && new RegExp("(?:^|[^\\w.-])" + esc(who.slice(who.indexOf("@") + 1)) + "(?![\\w-]|\\.\\w)", "i").test(cmd);
  if (REMOTE.test(cmd) || !LOCAL.test(cmd)) return false;
  return /^(?:\[sudo\][^:]*|doas \([^)]*\) )?password(?: for \S+)?:\s*$/i.test(lastLine(text));
}

module.exports = { mayType, sshPrompt, parseHosts };
