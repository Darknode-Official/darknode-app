#!/usr/bin/env node
// The terminal module (node-pty) is compiled on the build machine and only loads on a Linux
// system with a C library (glibc) at least as new as it asks for. Built on Ubuntu 26.04 it left
// 2.55.0 to 2.56.3 without terminals or sudo on Ubuntu 24.04. So stop the build when it asks for
// more than Ubuntu 22.04 has, or when that can't be read.
//   node scripts/check-glibc.cjs [file]     the module npm just compiled
//   electron-builder's afterPack hook       the module inside the packaged app
"use strict";
const fs = require("fs"), path = require("path");
const LIMIT = 35; // glibc 2.35: Ubuntu 22.04
const MODULE = "node_modules/node-pty/build/Release/pty.node";

function check(file) {
  let text = "";
  try { text = fs.readFileSync(file, "latin1"); } catch (e) { throw new Error("Can't read the terminal module: " + e.message); }
  const needs = text.startsWith("\x7fELF") ? [...text.matchAll(/GLIBC_2\.(\d+)/g)].map((m) => +m[1]) : [];
  if (!needs.length) throw new Error("Can't tell which glibc the terminal module needs: " + file);
  const need = Math.max(...needs);
  if (need > LIMIT) throw new Error("The terminal module needs glibc 2." + need + ", and the limit is 2." + LIMIT + " (Ubuntu 22.04): " + file);
  console.log("The terminal module needs glibc 2." + need + " (limit 2." + LIMIT + "): " + file);
  return need;
}

module.exports = async (ctx) => {
  if (ctx.electronPlatformName === "linux") check(path.join(ctx.appOutDir, "resources", "app.asar.unpacked", MODULE));
};
module.exports.check = check;

if (require.main === module) {
  try { check(process.argv[2] || path.join(__dirname, "..", MODULE)); } catch (e) { console.error(e.message); process.exit(1); }
}
