"use strict";
// Which real program is waiting for a password in a command's terminal (main process).
// lib/secret/autopass.js asks before it types the saved password.
//
// Text proves nothing: a command can print any prompt, and a function or a file can be
// called "sudo". So this looks at the running processes, and answers only when all of this
// is true. Anything it cannot read counts as "no".
//   - the program was started by this command, and is the one in the foreground, asleep
//   - it is the system's own file in /usr/bin, which only root can change:
//       ssh        the kernel names the file each process runs (/proc/PID/exe)
//       sudo, su,  that name is hidden for programs with root rights, so three facts are
//       doas       used: it gained root itself (its parent does not have it, so it is a
//                  setuid program root installed), it was started under that name, and its
//                  code is exactly as large as the system file's
//   - it is still asking: ssh is reading the terminal; sudo has started nothing yet
//   - no other program is reading the same terminal, or might be
//   - the terminal is not showing what is typed
//
// Linux only. macOS does not let an app check this, so waiting() is always null there.
//
// Verified by test/secret/ttyproc.test.mjs.
const fs = require("node:fs");
const { execFile } = require("node:child_process");

const ROOT_TOOLS = ["sudo", "su", "doas"];
// System call numbers. read = takes input from its first argument: read, readv, splice
// (Ubuntu 26.04's cat). idle = cannot take terminal input: write, wait4, waitid, futex, sleep.
const CALLS = { x64: { read: [0, 19, 275], idle: [1, 61, 247, 202, 35, 230] }, arm64: { read: [63, 65, 76], idle: [64, 260, 95, 98, 101, 115] } }[process.arch];
const PAGES = process.arch === "x64" ? [4096] : [4096, 16384, 65536];

const read = (f) => { try { return fs.readFileSync(f, "utf8"); } catch (_) { return null; } };
const link = (f) => { try { return fs.readlinkSync(f); } catch (_) { return null; } };
const list = (d) => { try { return fs.readdirSync(d); } catch (_) { return null; } };

function proc(pid) {
  const s = read(`/proc/${pid}/stat`); if (!s) return null;
  const f = s.slice(s.lastIndexOf(")") + 2).split(" ");
  return { pid: +pid, name: s.slice(s.indexOf("(") + 1, s.lastIndexOf(")")), state: f[0], ppid: +f[1], pgrp: +f[2], tty: +f[4], front: +f[5], start: f[19] };
}
const uids = (pid) => { const m = /^Uid:\s+(\d+)\s+(\d+)/m.exec(read(`/proc/${pid}/status`) || ""); return m && { real: +m[1], eff: +m[2] }; };

// The system's copy of a program, or null when it is missing or others could change it.
function systemFile(name, setuid) {
  try {
    const f = fs.realpathSync("/usr/bin/" + name), s = fs.statSync(f);
    return s.isFile() && s.uid === 0 && !(s.mode & 0o022) && (!setuid || s.mode & 0o4000) ? f : null;
  } catch (_) { return null; }
}

// The size of a program's code in memory pages, worked out from its file the way the kernel
// does for /proc/PID/statm. One value for each page size this computer might use.
function codePages(file) {
  const b = fs.readFileSync(file); let lo = Infinity, hi = 0;
  if (b.readUInt32BE(0) !== 0x7f454c46 || b[4] !== 2 || b[5] !== 1) return [];
  for (let i = 0, at = Number(b.readBigUInt64LE(32)); i < b.readUInt16LE(56); i++, at += b.readUInt16LE(54)) {
    if (b.readUInt32LE(at) !== 1 || !(b.readUInt32LE(at + 4) & 1)) continue;
    const start = Number(b.readBigUInt64LE(at + 16)); lo = Math.min(lo, start); hi = Math.max(hi, start + Number(b.readBigUInt64LE(at + 32)));
  }
  return hi ? PAGES.map((p) => Math.ceil(hi / p) - Math.floor(lo / p)) : [];
}

// "ssh", "sudo", "su", "doas", or "" for anything else.
function identify(p, children) {
  const u = uids(p.pid), up = uids(p.ppid); if (!u || !up) return "";
  if (u.eff === process.getuid()) {
    const f = systemFile("ssh"); if (!f || link(`/proc/${p.pid}/exe`) !== f) return "";
    // A library loaded into ssh could read the password. The app's own settings are fine.
    const env = (read(`/proc/${p.pid}/environ`) || "").split("\0");
    return env.length > 1 && ["LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"].every((k) => { const e = env.find((x) => x.startsWith(k + "=")); return !e || e.slice(k.length + 1) === (process.env[k] || ""); }) ? "ssh" : "";
  }
  if (u.eff !== 0 || up.eff === 0 || !ROOT_TOOLS.includes(p.name) || children) return "";
  const args = argsOf(p.pid), f = systemFile(p.name, true); if (!args || !f) return "";
  // sudo -S reads standard input and sudo -A runs another program, so neither takes it from here.
  if (p.name === "sudo" && args.some((a) => /^-[a-zA-Z]*[SA]/.test(a) || /^--(?:stdin|askpass)/.test(a))) return "";
  const code = +(read(`/proc/${p.pid}/statm`) || "").split(" ")[3];
  try { return code > 0 && codePages(f).includes(code) ? p.name : ""; } catch (_) { return ""; }
}
const argsOf = (pid) => { const c = read(`/proc/${pid}/cmdline`); return c ? c.replace(/\0$/, "").split("\0").slice(1) : null; };

// Is this open file the terminal? "yes", "maybe" (opened as /dev/tty, which does not say which
// terminal it is) or "". Names are not enough: a container has a /dev/pts/0 of its own, and
// sees this one under another name.
function isTerminal(f, tty) {
  const l = link(f); if (l === "/dev/tty") return "maybe";
  if (!l || !/^(?:\/dev\/pts)?\/\d+$/.test(l)) return "";
  try { const a = fs.statSync(f), b = fs.statSync(tty); return a.rdev === b.rdev && a.dev === b.dev ? "yes" : ""; } catch (_) { return "maybe"; }
}

// What a process is doing with the terminal: "reads", "idle", or "unknown".
function terminalUse(pid, tty) {
  const tasks = list(`/proc/${pid}/task`); if (!tasks || !CALLS) return "unknown";
  let use = "idle";
  for (const t of tasks) {
    const [nr, fd] = (read(`/proc/${pid}/task/${t}/syscall`) || "").split(" ");
    if (!/^\d+$/.test(nr)) return "unknown";
    if (CALLS.idle.includes(+nr)) continue;
    if (!CALLS.read.includes(+nr)) return "unknown"; // waiting for several things at once: may include the terminal
    const f = `/proc/${pid}/fd/${Number(fd)}`; if (!link(f)) return "unknown";
    if (isTerminal(f, tty)) use = "reads";
  }
  return use;
}

// The one program waiting for a password in the terminal of `rootPid`, or null.
function find(rootPid) {
  const all = new Map((list("/proc") || []).filter((x) => /^\d+$/.test(x)).map(proc).filter(Boolean).map((p) => [p.pid, p]));
  const root = all.get(rootPid); if (!root || !root.tty) return null;
  const minor = (root.tty & 0xff) | ((root.tty >> 12) & 0xfff00), major = (root.tty >> 8) & 0xfff; if (major < 136 || major > 143) return null;
  const tty = "/dev/pts/" + ((major - 136) * 256 + minor);
  const started = (p) => { for (let i = 0; p && i < 200; i++, p = all.get(p.ppid)) if (p.pid === rootPid) return true; return false; };
  // Runs under another command of the app, or in a terminal that was open before this one.
  const elsewhere = (p) => {
    for (let a = all.get(p.ppid), i = 0; a && a.pid > 1 && a.pid !== rootPid && i < 200; a = all.get(a.ppid), i++) if (a.pid === process.pid || (a.tty && a.tty !== root.tty && +a.start < +root.start)) return true;
    return false;
  };
  const parents = new Set([...all.values()].map((p) => p.ppid));
  const hits = [...all.values()].filter((p) => p.tty === root.tty && p.pgrp === p.front && p.state === "S" && started(p)).map((p) => ({ ...p, kind: identify(p, parents.has(p.pid)) })).filter((p) => p.kind);
  const waiting = hits.filter((p) => p.kind !== "ssh" || terminalUse(p.pid, tty) === "reads"); if (waiting.length !== 1) return null;
  const w = waiting[0];
  for (const p of all.values()) {
    if (p.pid === w.pid || p.pid === process.pid || p.state === "Z") continue;
    // /dev/tty could be this terminal, unless the program is older or belongs elsewhere.
    const here = p.tty === root.tty || (list(`/proc/${p.pid}/fd`) || []).some((n) => { const t = isTerminal(`/proc/${p.pid}/fd/${n}`, tty); return t === "yes" || (t && +p.start >= +root.start && !elsewhere(p)); });
    if (here && terminalUse(p.pid, tty) !== "idle") return null;
  }
  return { pid: w.pid, start: w.start, kind: w.kind, tty };
}

const run = (file, args, cwd) => new Promise((res) => { try { execFile(file, args, { cwd, timeout: 3000, env: { ...process.env, LC_ALL: "C" } }, (e, out) => res(e ? "" : String(out))).stdin.end(); } catch (_) { res(""); } });

// "user@host" an ssh process is logging in to, from its own arguments. ssh -G prints what
// ssh makes of them, settings files included, without connecting. "" when unsure.
async function sshTarget(pid) {
  const f = systemFile("ssh"), args = argsOf(pid), cwd = link(`/proc/${pid}/cwd`); if (!f || !args || !cwd) return "";
  const o = {}; for (const l of (await run(f, ["-G", ...args], cwd)).split("\n")) { const i = l.indexOf(" "); if (i > 0 && !(l.slice(0, i) in o)) o[l.slice(0, i)] = l.slice(i + 1).trim(); }
  if (!o.user || !o.hostname || o.hostkeyalias || !/^(?:ask|true|yes)$/.test(o.stricthostkeychecking || "")) return ""; // no server check: it could be anyone
  return (o.user + "@" + o.hostname).toLowerCase();
}

// { pid, kind, target } for the program waiting for a password, or null.
async function waiting(rootPid) {
  if (process.platform !== "linux" || !CALLS) return null;
  const a = find(rootPid); if (!a) return null;
  const [mode, target] = await Promise.all([run("/usr/bin/stty", ["-F", a.tty, "-a"], "/"), a.kind === "ssh" ? sshTarget(a.pid) : ""]);
  if (!/(?:^|\s)-echo(?:\s|$)/.test(mode) || (a.kind === "ssh" && !target)) return null;
  const b = find(rootPid); // still the same program, and still alone
  return b && b.pid === a.pid && b.start === a.start ? { pid: a.pid, kind: a.kind, target } : null;
}

module.exports = { waiting };
