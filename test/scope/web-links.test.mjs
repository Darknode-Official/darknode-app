// Every darknode.ai link the app opens must land on a real page. The Web tools grid
// (renderer/app.js flagship() GROUPS, plus the Toolbox tiles in renderer/webtools-catalog.js)
// and any other hard-coded https://darknode.ai/<path> link in renderer/, main.js and lib/ are
// checked against test/fixtures/darknode-web-paths.json: the paths the website serves AND the
// Deck opens (an old id of a merged tool is not one of them).
//
// When the website adds, renames or removes a page, refresh the snapshot from a darknode-web
// checkout and commit it:  node scripts/sync-web-paths.mjs   (or DARKNODE_WEB_REPO=<path>).
import { test, group, assert } from "../harness.mjs";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (f) => readFileSync(join(ROOT, f), "utf8").replace(/\r\n/g, "\n"); // a Windows checkout has CRLF
const SNAP = JSON.parse(read("test/fixtures/darknode-web-paths.json"));
const ALIVE = new Set(SNAP.paths);

// [group, [[id, label], ...]] from the source, the way the grid builds it.
export function gridEntries(appSrc, catalogSrc) {
  const block = appSrc.match(/const GROUPS = \[\n([\s\S]*?)\n\s*\];/);
  if (!block) throw new Error("renderer/app.js: flagship() GROUPS not found");
  const out = [];
  for (const line of block[1].split("\n")) {
    const g = line.match(/^\s*\["([^"]+)", \[/);
    if (!g) throw new Error("unexpected GROUPS line: " + line.trim());
    for (const m of line.matchAll(/\["([^"]*)", "((?:[^"\\]|\\.)*)"\]/g)) out.push([g[1], m[1], m[2]]);
  }
  const mini = catalogSrc.match(/^window\.WT_MINI = (\[.*\]);\s*$/m);
  if (!mini) throw new Error("renderer/webtools-catalog.js: WT_MINI not found");
  for (const [g, items] of JSON.parse(mini[1])) for (const [id, label] of items) out.push([g, id, label]);
  return out;
}

// Path of a darknode.ai URL as the site routes it: no leading/trailing slash, query or hash.
export const pathOf = (url) => new URL(url).pathname.replace(/^\/+|\/+$/g, "");

// Literal https://darknode.ai/... URLs in the shipped code.
export function hardcodedLinks() {
  const files = execFileSync("git", ["ls-files", "renderer", "main.js", "lib"], { cwd: ROOT }).toString().split("\n")
    .filter((f) => /\.(js|mjs|cjs|html)$/.test(f));
  const out = [];
  for (const f of files) {
    read(f).split("\n").forEach((line, i) => {
      for (const m of line.matchAll(/https?:\/\/(?:www\.)?darknode\.ai(?![\w.-])[^\s"'`)<>\\]*/g)) out.push({ where: f + ":" + (i + 1), url: m[0] });
    });
  }
  return out;
}

export const deadIn = (entries, alive) => entries.filter(([, id]) => !alive.has(id)).map(([g, id, label]) => g + ": " + id + " (" + label + ")");

group("web links: every darknode.ai link in the app opens a real page", () => {
  const entries = gridEntries(read("renderer/app.js"), read("renderer/webtools-catalog.js"));

  test("the snapshot is the generated one and covers the site", () => {
    assert.ok(Array.isArray(SNAP.paths) && SNAP.paths.length > 100, "snapshot has paths");
    assert.ok(ALIVE.has("") && ALIVE.has("docs") && ALIVE.has("overview"), "root, docs and a Deck scene are present");
    assert.deepEqual([...SNAP.paths].sort(), SNAP.paths, "sorted, as scripts/sync-web-paths.mjs writes it");
  });

  test("the grid was read", () => {
    assert.ok(entries.length > 100, "grid entries found: " + entries.length);
    assert.ok(entries.some(([, id]) => id === "cvesearch"), "a platform entry");
    assert.ok(entries.some(([, id]) => id.startsWith("tool-")), "a Toolbox tile");
  });

  test("every Web tools grid link is a live darknode.ai path", () => {
    const dead = deadIn(entries, ALIVE);
    assert.equal(dead.length, 0, dead.length + " dead link(s) (fix the id, or refresh the snapshot if the site changed):\n  " + dead.join("\n  "));
  });

  test("no grid id is listed twice", () => {
    const seen = new Set(), dup = [];
    for (const [, id] of entries) { if (seen.has(id)) dup.push(id); seen.add(id); }
    assert.equal(dup.length, 0, "duplicates: " + dup.join(", "));
  });

  test("every hard-coded darknode.ai link in renderer/, main.js and lib/ is a live path", () => {
    const links = hardcodedLinks();
    assert.ok(links.length > 0, "found the site links");
    const dead = links.filter((l) => !ALIVE.has(pathOf(l.url))).map((l) => l.where + "  " + l.url);
    assert.equal(dead.length, 0, "\n  " + dead.join("\n  "));
  });

  test("a dead id is caught", () => {
    const bad = [["Test", "cvesearch", "CVE Search"], ["Test", "hydra", "HYDRA"], ["Test", "threatfeed", "Threat Intel Feed"], ["Test", "tool-col-hex-rgb", "HEX to RGB"], ["Test", "tool-base64", "Base64"]];
    assert.deepEqual(deadIn(bad, ALIVE), ["Test: hydra (HYDRA)", "Test: threatfeed (Threat Intel Feed)", "Test: tool-col-hex-rgb (HEX to RGB)"]);
    assert.equal(pathOf("https://darknode.ai/#docs"), "");
    assert.equal(pathOf("https://darknode.ai/cvesearch?app=1"), "cvesearch");
    assert.notOk(ALIVE.has(pathOf("https://darknode.ai/hydra")), "removed attack page");
  });
});
