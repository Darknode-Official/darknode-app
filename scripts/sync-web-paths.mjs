#!/usr/bin/env node
// sync-web-paths: snapshot the darknode.ai paths a link from the app can open.
//
// The Web tools grid (renderer/app.js flagship()) and a few buttons open
// https://darknode.ai/<path>. The app's CI cannot see the web repo, so
// test/scope/web-links.test.mjs checks every such link against the snapshot this
// script writes to test/fixtures/darknode-web-paths.json.
//
// Refresh it whenever the website adds, renames or removes a page, then commit the
// fixture with the change that needs it:
//
//   node scripts/sync-web-paths.mjs                     # reads ../darknode-web
//   DARKNODE_WEB_REPO=/path/to/darknode-web node scripts/sync-web-paths.mjs
//   node scripts/sync-web-paths.mjs /path/to/darknode-web
//
// The path is the web repo's root (not its public/ folder, which is what
// DARKNODE_WEB means to sync-web.mjs). Nothing in the web repo is written.
//
// A path is alive only when both of these hold, computed from the web repo's own sources:
//   1. Hosting serves it: scripts/lib/hosting-routes.mjs appSegments() (the same list that
//      builds firebase.json's rewrites; anything else is a real 404), or a tool-<id> path.
//   2. The Deck opens it (signed-in users and the app's ?app=1 guest both land in the Deck):
//      - a scene path, as deck-ui.js routeOf() reads it (deck/routes.js SCENES, SCENE_PATH);
//      - a section id the Deck's isSec() knows: console-nav.js NAV groups after RETIRED,
//        filtered the way renderDeck() filters them (DECK_DENY_GROUPS, DECK_DENY_SECS,
//        DECK_DENY_LABEL unless DECK_KEEP_LABEL), plus the Deck's own NAV_DEF tools. A
//        hyphenated path opens the camelCase id;
//      - tool-<id> for a mini-tool in tools-manifest.js that is not RETIRED.
// Plan gating is not applied: a tool above the visitor's plan opens Plans, not "not found".
// Old ids of merged tools (auth.js ALIAS) are not alive: the Deck does not apply ALIAS.

import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const APP_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const OUT = join(APP_ROOT, "test", "fixtures", "darknode-web-paths.json");

const STR = /"((?:[^"\\]|\\.)*)"/g;
const strings = (s) => [...s.matchAll(STR)].map((m) => JSON.parse('"' + m[1] + '"'));
const must = (m, what) => { if (!m) throw new Error("darknode-web source changed shape: " + what + " not found"); return m; };
const regexLiteral = (src, name) => {
  const m = must(src.match(new RegExp("const " + name + " = /(.+)/([a-z]*);\\s*$", "m")), name);
  return new RegExp(m[1], m[2]);
};

// console-nav.js: the NAV groups (one G(...) per line) and the RETIRED ids.
function consoleNav(src) {
  const nav = must(src.match(/^export const NAV = \[\n([\s\S]*?)\n\];/m), "console-nav.js NAV")[1];
  const groups = [];
  for (const line of nav.split("\n")) {
    if (!/^\s*G\(/.test(line)) continue;
    const id = must(line.match(/^\s*G\("([\w-]+)"/), "NAV group id")[1];
    const items = [...line.matchAll(/\["([\w-]+)",\s*"((?:[^"\\]|\\.)*)"/g)].map((m) => ({ sec: m[1], label: JSON.parse('"' + m[2] + '"') }));
    groups.push({ id, items });
  }
  if (!groups.length) throw new Error("darknode-web source changed shape: no NAV groups");
  const ret = must(src.match(/export const RETIRED = new Set\(\[([\s\S]*?)\]\);/), "console-nav.js RETIRED")[1];
  const spread = ret.match(/\.\.\.\[([^\]]*)\]\.map\(\(id\) => "tool-" \+ id\)/);
  const plain = spread ? ret.slice(0, spread.index) + ret.slice(spread.index + spread[0].length) : ret;
  const retired = new Set([...strings(plain), ...(spread ? strings(spread[1]).map((id) => "tool-" + id) : [])]);
  for (const g of groups) g.items = g.items.filter((i) => !retired.has(i.sec));
  return { groups, retired };
}

// deck-ui.js renderDeck(): which catalog tools the Deck keeps, and its own sidebar tools.
function deckSecs(deckSrc, groups) {
  const denyGroups = new Set(strings(must(deckSrc.match(/const DECK_DENY_GROUPS = new Set\(\[([^\]]*)\]\)/), "DECK_DENY_GROUPS")[1]));
  const denySecs = new Set(strings(must(deckSrc.match(/const DECK_DENY_SECS = new Set\(\[([^\]]*)\]\)/), "DECK_DENY_SECS")[1]));
  const denyLabel = regexLiteral(deckSrc, "DECK_DENY_LABEL"), keepLabel = regexLiteral(deckSrc, "DECK_KEEP_LABEL");
  const out = new Set();
  for (const g of groups) {
    if (denyGroups.has(g.id)) continue;
    for (const it of g.items) if (!denySecs.has(it.sec) && (keepLabel.test(it.label) || !denyLabel.test(it.label))) out.add(it.sec);
  }
  const navDef = must(deckSrc.match(/const NAV_DEF = \[\n([\s\S]*?)\n\s*\];/), "NAV_DEF")[1];
  for (const m of navDef.matchAll(/\["tool",\s*"([\w-]+)"/g)) if (m[1] !== "admin") out.add(m[1]);
  return out;
}

export async function computePaths(webRoot) {
  const read = (f) => readFileSync(join(webRoot, f), "utf8");
  const load = (f) => import(pathToFileURL(join(webRoot, f)).href);
  const { appSegments } = await load("scripts/lib/hosting-routes.mjs");
  const { SCENES, SCENE_PATH } = await load("public/js/deck/routes.js");
  const { TOOL_META } = await load("public/js/tools-manifest.js");
  const served = new Set(appSegments());

  const { groups, retired } = consoleNav(read("public/js/console-nav.js"));
  const alive = new Set([""]); // the site root: the Deck's overview (or the landing, signed out)
  for (const k of Object.keys(SCENES)) {
    if (k === "section") continue;
    const p = k in SCENE_PATH ? SCENE_PATH[k] : k;
    if (p && served.has(p)) alive.add(p);
  }
  if (served.has("overview")) alive.add("overview"); // routeOf() takes /overview too (the weekly digest links it)
  for (const sec of deckSecs(read("public/js/deck-ui.js"), groups)) {
    if (sec.startsWith("tool-")) continue; // mini-tools below
    for (const p of new Set([sec, sec.replace(/[A-Z]/g, (c) => "-" + c.toLowerCase())])) if (served.has(p)) alive.add(p);
  }
  for (const t of TOOL_META) if (/^[a-z0-9-]+$/.test(t.id) && !retired.has("tool-" + t.id)) alive.add("tool-" + t.id);
  return [...alive].sort();
}

function webCommit(webRoot) {
  try {
    const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: webRoot }).toString().trim();
    const dirty = execFileSync("git", ["status", "--porcelain"], { cwd: webRoot }).toString().trim() !== "";
    return { commit, dirty };
  } catch (_) { return { commit: "", dirty: null }; }
}

async function main() {
  const webRoot = resolve(process.argv[2] || process.env.DARKNODE_WEB_REPO || join(APP_ROOT, "..", "darknode-web"));
  if (!existsSync(join(webRoot, "scripts", "lib", "hosting-routes.mjs"))) {
    console.error("sync-web-paths: no darknode-web checkout at " + webRoot + " (pass its path, or set DARKNODE_WEB_REPO)");
    process.exit(1);
  }
  const paths = await computePaths(webRoot);
  const doc = {
    _about: "darknode.ai paths a link from the app can open. Generated by scripts/sync-web-paths.mjs; do not edit by hand. Checked by test/scope/web-links.test.mjs.",
    source: webCommit(webRoot),
    paths,
  };
  writeFileSync(OUT, JSON.stringify(doc, null, 2) + "\n");
  console.log("sync-web-paths: " + paths.length + " paths from " + webRoot + " -> " + OUT.slice(APP_ROOT.length + 1));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
