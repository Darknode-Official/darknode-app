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
    assert.ok(main.includes("new ScopeEnforcer(govCwd(), { ownership: ownership(), scanLog: scanLog() })"), "enforcer uses the ownership checker and the scan log");
  });

  test("every gated handler awaits the gate", () => {
    for (const kind of ["scan", "fuzz", "http", "tls", "subdomains"]) assert.ok(main.includes('await scope().enforce("' + kind + '"'), kind);
    const rest = main.replace(/await scope\(\)\.enforce\(/g, "").replace("(kind, host, meta) => scope().enforce(kind, host,", "");
    assert.notOk(/scope\(\)\.enforce\(/.test(rest), "no un-awaited enforce call");
  });

  test("the scan log is written from the gate and readable (read-only) in Settings", () => {
    assert.ok(/createScanLog\(\{ file: path\.join\(govCwd\(\), "scan-log\.jsonl"\) \}\)/.test(main), "log is <userData>/scan-log.jsonl");
    for (const [ch, label] of [["scan:ports", '"scan"'], ["fuzz:dirs", '"fuzz"'], ["nmap:scan", '"nmap"']]) {
      const h = main.indexOf('ipcMain.handle("' + ch + '"'), body = main.slice(h, main.indexOf("ipcMain.handle(", h + 10));
      assert.ok(body.includes("label: " + label) && body.includes("source:"), ch + " labels its scan-log line");
    }
    assert.ok(main.includes('ipcMain.handle("scanlog:recent"') && preload.includes('ipcRenderer.invoke("scanlog:recent"'), "read-only IPC");
    assert.notOk(/scanlog:(append|write|clear|remove)/.test(main + preload), "no renderer path writes or clears the log");
    assert.ok(app.includes("S.scanLogRecent(") && app.includes('source: "assistant:nmap_scan"'), "Settings shows it; the Assistant's nmap is labelled");
  });

  test("the Assistant's shell commands are gated in main before anything is spawned", () => {
    const h = main.indexOf('ipcMain.handle("agent:exec"');
    assert.ok(h > 0, "agent:exec handler");
    const body = main.slice(h, main.indexOf("const agentExecRun", h));
    assert.ok(body.includes("await gateAgentCommand(") && body.indexOf("await gateAgentCommand(") < body.indexOf("agentExecRun("), "the gate runs before the command");
    assert.ok(main.includes('require("./lib/scope/cmdgate")'), "uses lib/scope/cmdgate.js");
    const g = main.slice(main.indexOf("async function gateAgentCommand("), main.indexOf("async function gateAgentCommand(") + 1200);
    assert.ok(g.includes('await scope().enforce("scan", h,') && g.includes("return refusal(g)"), "each host goes through the scanner's gate");
    assert.ok(g.includes("if (!probe.hosts.length)"), "a command with no readable target is refused");
    assert.notOk(/agentExecRun\(/.test(main.slice(0, h)), "nothing calls the runner except the gated handler");
  });

  test("the unused run channel is gone", () => {
    assert.notOk(main.includes('ipcMain.handle("run"'), "main");
    assert.notOk(preload.includes('ipcRenderer.invoke("run"'), "preload");
    assert.notOk(/\bS\.run\(|function runInto\(/.test(app), "renderer");
  });

  test("playbooks run only through the main-process handler, gated before spawn", () => {
    const h = main.indexOf('ipcMain.handle("playbook:run"');
    assert.ok(h > 0, "playbook:run handler");
    const body = main.slice(h, main.indexOf("ipcMain.handle(", h + 10));
    const gate = body.indexOf("await preparePlaybook("), sp = body.indexOf("spawn(");
    assert.ok(gate > 0 && sp > gate, "preparePlaybook (which enforces scan) runs before spawn");
    assert.ok(body.indexOf("if (built.refused) return refusal(built.refused)") < sp, "a refusal returns before spawn");
    assert.ok(preload.includes('ipcRenderer.invoke("playbook:run"'), "preload exposes playbook:run");
    // the renderer holds no playbook commands and never hands one to the terminal
    for (const frag of ["--top-ports", "gobuster dir", "subfinder -d", "nikto -h", "playbookCmd", "const PLAYBOOKS"]) assert.notOk(app.includes(frag), frag);
    assert.ok(app.includes("S.playbookRun("), "renderer asks main to run it");
  });

  test("nmap runs only through main, gated on ownership before execFile, no SYN/OS options", () => {
    const h = main.indexOf('ipcMain.handle("nmap:scan"');
    assert.ok(h > 0, "nmap:scan handler");
    const body = main.slice(h, main.indexOf("ipcMain.handle(", h + 10));
    const gate = body.indexOf('await scope().enforce("scan", built.host,'), ex = body.indexOf("execFile(");
    assert.ok(gate > 0 && ex > gate, "enforce(scan) before execFile");
    assert.ok(body.indexOf("return refusal(g)") < ex, "a refusal returns before execFile");
    assert.ok(preload.includes('ipcRenderer.invoke("nmap:scan"'), "preload exposes nmap:scan");
    const t = app.indexOf("nmap_scan: {");
    assert.ok(t > 0, "nmap_scan tool");
    const tool = app.slice(t, app.indexOf("screenshot_vm:", t));
    assert.ok(tool.includes("gated: true") && tool.includes("S.nmapScan("), "nmap_scan is ownership-gated through main");
    assert.notOk(/flags/.test(tool), "no free-form flags param");
    for (const frag of ["-sS", "SYN", "OS detection", "-O "]) assert.notOk(tool.includes(frag), frag);
    assert.notOk(/SYN scan|OS detection|\bnmap -sS\b|nmap -O\b/.test(app), "no SYN/OS wording in the renderer");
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
