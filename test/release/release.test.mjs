// What people download must work on older Linux systems, and must be the files that were tested.
import assert from "node:assert/strict";
import { test, group } from "../harness.mjs";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import hook from "../../scripts/check-glibc.cjs";

const root = fileURLToPath(new URL("../../", import.meta.url));
const quiet = (f) => { const l = console.log; console.log = () => {}; try { return f(); } finally { console.log = l; } };
const withDir = async (f) => { const d = mkdtempSync(join(tmpdir(), "dn-rel-")); try { await f(d); } finally { rmSync(d, { recursive: true, force: true }); } };
const elf = (...v) => "\x7fELF\0" + v.map((x) => "GLIBC_" + x + "\0").join("");

group("release · the terminal module loads on Ubuntu 22.04", () => {
  test("accepts up to glibc 2.35 and refuses newer", () => withDir((d) => {
    const f = join(d, "pty.node"), at = (...v) => { writeFileSync(f, elf(...v), "latin1"); return quiet(() => hook.check(f)); };
    assert.equal(at("2.4", "2.34", "2.2.5"), 34);
    assert.equal(at("2.35"), 35);
    assert.throws(() => at("2.34", "2.42"), /needs glibc 2\.42/);
  }));

  test("a missing, empty or unreadable module fails", () => withDir((d) => {
    const f = join(d, "pty.node");
    assert.throws(() => hook.check(f), /Can't read/);
    assert.throws(() => hook.check(d), /Can't read/);
    for (const bad of ["", "\x7fELF", "not a module GLIBC_2.34"]) { writeFileSync(f, bad, "latin1"); assert.throws(() => hook.check(f), /Can't tell/); }
  }));

  test("packaging checks the copy inside the Linux app", () => withDir(async (d) => {
    const ctx = { electronPlatformName: "linux", appOutDir: d }, f = join(d, "resources/app.asar.unpacked/node_modules/node-pty/build/Release/pty.node");
    await assert.rejects(hook(ctx), /Can't read/);
    mkdirSync(dirname(f), { recursive: true }); writeFileSync(f, elf("2.42"), "latin1");
    await assert.rejects(hook(ctx), /2\.42/);
    await hook({ electronPlatformName: "win32", appOutDir: d });
    assert.equal(JSON.parse(readFileSync(join(root, "package.json"), "utf8")).build.afterPack, "./scripts/check-glibc.cjs");
  }));
});

group("release · a tag only makes a draft", () => {
  test("the packager uploads to a draft, and the release uses the locked versions", () => {
    const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8")), yml = readFileSync(join(root, ".github/workflows/build.yml"), "utf8");
    assert.deepEqual(pkg.build.publish.map((p) => p.releaseType), ["draft"]);
    assert.ok(/gh release create .* --draft /.test(yml) && !/--draft=false/.test(yml));
    assert.ok(/run: npm ci\b/.test(yml) && !/npm install/.test(yml));
  });
});
