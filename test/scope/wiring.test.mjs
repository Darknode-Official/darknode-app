// The app wiring around proof of ownership, read from the source: the old self-attested
// scope records and the attack features are gone, the ownership IPC is in place, and
// every active handler awaits the gate. (The gate's behaviour is in enforce/authz tests.)
import { test, group, assert } from "../harness.mjs";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (f) => readFileSync(join(root, f), "utf8");
const main = read("main.js"), preload = read("preload.js"), app = read("renderer/app.js"), html = read("renderer/index.html");

group("scope.wiring: proof of ownership in the app", () => {
  test("the self-attestation path is gone from main, preload and renderer", () => {
    for (const ch of ["scope:authorize", "scope:list", "scope:revoke", "scope:check"]) {
      assert.notOk(main.includes('"' + ch + '"'), "main " + ch);
      assert.notOk(preload.includes('"' + ch + '"'), "preload " + ch);
    }
    for (const fn of ["scopeAuthorize", "scopeList", "scopeRevoke", "scopeCheck", "ensureScope", "addAuthorization"]) assert.notOk(app.includes(fn), "renderer " + fn);
    assert.notOk(/s_scope|s_guard|outOfScope|guardOn/.test(app), "old prefix scope list and guard toggle");
  });

  test("ownership IPC is handled in main and exposed in the preload", () => {
    for (const ch of ["ownership:token", "ownership:verify", "ownership:list", "ownership:remove", "ownership:check"]) {
      assert.ok(main.includes('ipcMain.handle("' + ch + '"'), "main " + ch);
      assert.ok(preload.includes('ipcRenderer.invoke("' + ch + '"'), "preload " + ch);
    }
    assert.ok(/createOwnership\(\{ file: path\.join\(govCwd\(\), "ownership\.json"\) \}\)/.test(main), "store is <userData>/ownership.json");
    assert.ok(main.includes("new ScopeEnforcer(govCwd(), { ownership: ownership() })"), "enforcer uses the ownership checker");
  });

  test("every gated handler awaits the gate", () => {
    for (const kind of ["scan", "fuzz", "http", "tls", "subdomains"]) assert.ok(main.includes('await scope().enforce("' + kind + '"'), kind);
    assert.notOk(/[^t] scope\(\)\.enforce\(/.test(main.replace(/await scope\(\)\.enforce\(/g, "")), "no un-awaited enforce call");
  });

  test("the offensive tool launcher and its installer are gone", () => {
    assert.notOk(main.includes("tool:install"), "main tool:install");
    assert.notOk(preload.includes("tool:install"), "preload tool:install");
    const m = /const NATIVE_SECTIONS = new Set\(\[([^\]]*)\]\)/.exec(main);
    assert.ok(m, "NATIVE_SECTIONS found");
    for (const sec of ["tools", "payloads", "engagement"]) assert.notOk(m[1].includes('"' + sec + '"'), "native section " + sec);
    for (const sec of ["tools", "payloads", "engagement"]) assert.notOk(html.includes('data-sec="' + sec + '"'), "nav " + sec);
  });

  test("the Assistant has no attack tools", () => {
    for (const t of ["msf_exploit", "hydra_bruteforce", "sqlmap_scan", "reverse_shell_listener", "hashcat_crack", "pivot:", "run_playbook", "list_playbooks", "ATTACK_PLAYBOOKS", "revshellCmd", "msfvenom -p"])
      assert.notOk(app.includes(t), t);
    assert.ok(app.includes("await foreignHosts(name, args)"), "agent guard runs in every mode");
    assert.ok(app.includes("await foreignHosts(call.tool, call.args)"), "home chat guard runs in every mode");
  });

  test("the renderer loads the host finder before app.js and uses no inline handlers", () => {
    const h = html.indexOf('src="../lib/scope/hosts.js"'), a = html.indexOf('src="app.js"');
    assert.ok(h > 0 && h < a, "hosts.js before app.js");
    assert.notOk(/\son[a-z]+\s*=\s*["']/i.test(app), "no inline on*= attributes in app.js markup");
    const code = app.split("\n").filter((l) => !/^\s*\/\//.test(l)).join("\n");
    assert.notOk(/(^|[^.\w$])(alert|confirm|prompt)\s*\(/m.test(code), "no native dialogs");
  });
});
