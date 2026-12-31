// The Assistant's saved password is typed only into the real program that is waiting for
// it. test/secret/ttyproc.test.mjs checks how that program is found.
import { test, group, assert } from "../harness.mjs";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const A = createRequire(import.meta.url)("../../lib/secret/autopass.js");
const SSH = "Warning: Permanently added 'lab1'.\r\nroot@lab1's password: ", KBD = "(root@lab1) Password: ", SUDO = "[sudo] password for me: ";
const ssh = (target, pid = 7) => ({ pid, kind: "ssh", target }), sudo = { pid: 8, kind: "sudo", target: "" }, su = { pid: 9, kind: "su", target: "" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

group("secret.autopass: where the saved password goes", () => {
  test("no real program waiting: never typed, whatever the text says", () => {
    for (const t of [SSH, KBD, SUDO, "Password: ", "doas (me@pc) password: "]) assert.notOk(A.mayType(null, t, "root@lab1"), t);
  });
  test("ssh: only for a listed server, in both of ssh's prompt forms", () => {
    for (const p of [SSH, KBD]) { assert.ok(A.mayType(ssh("root@lab1"), p, "x@y\nRoot@Lab1")); for (const h of ["", [], "root@lab2", "lab1", "admin@lab1", undefined]) assert.notOk(A.mayType(ssh("root@lab1"), p, h), String(h)); }
  });
  test("ssh evil.example good.example: another server's prompt gets nothing", () => {
    const t = "root@good.example's password: ";
    assert.notOk(A.mayType(ssh("root@evil.example"), t, "root@good.example"));
    assert.notOk(A.mayType(ssh("root@evil.example"), "root@evil.example's password: ", "root@good.example"));
    assert.notOk(A.mayType(ssh("guest@good.example"), t, "root@good.example"), "another account on the same server");
    assert.notOk(A.mayType(sudo, t, "root@good.example")); assert.notOk(A.mayType(ssh("root@good.example"), SUDO, "root@good.example"));
  });
  test("sudo and su get it only at their own prompt", () => {
    assert.ok(A.mayType(sudo, SUDO, "")); assert.ok(A.mayType(sudo, "x\r\n\x1b[1m[sudo: authenticate] Password: \x1b[0m", "")); assert.ok(A.mayType(su, "Password: ", ""));
    for (const [w, t] of [[su, SUDO], [sudo, "Password for root@//evil/share: "], [sudo, "Enter the password of your bank: "], [su, "the password: is"], [{ kind: "constructor" }, SUDO]]) assert.notOk(A.mayType(w, t, ""), t);
  });
  test("key passphrases get nothing", () => assert.notOk(A.mayType(ssh("root@lab1"), "Enter passphrase for key '/home/t/k': ", "root@lab1")));
  test("the list keeps only user@host", () => assert.deepEqual(A.parseHosts("a@b, c@D.e\n junk;a@b 'x@y"), ["a@b", "c@d.e"]));

  const typer = (found, hosts = "root@lab1", password = "pw") => { const sent = []; const t = A.createTyper({ password, hosts, pause: 1, waiting: async () => (typeof found === "function" ? found() : found), write: (x) => sent.push(x) }); return { t, sent }; };
  test("typed once; asked again by the same program means it was refused, and the message says so", async () => {
    for (const [w, p, name] of [[ssh("root@lab1"), SSH, "root@lab1"], [sudo, SUDO, "this computer"]]) {
      const { t, sent } = typer(w); t.data(p); await sleep(150); assert.deepEqual(sent, ["pw\r"]); assert.equal(t.note(), "");
      t.data("\r\nSorry, try again.\r\n" + p); await sleep(150); assert.equal(sent.length, 1);
      assert.ok(t.note().includes("was typed for " + name + ", and it was refused") && !/did not type/.test(t.note()), t.note());
    }
  });
  test("a second program asking for the same password is not called a refusal", async () => {
    let pid = 1; const { t, sent } = typer(() => ssh("root@lab1", pid)); t.data(SSH); await sleep(150); pid = 2; t.data("\r\nok\r\n" + SSH); await sleep(150);
    assert.equal(sent.length, 1); assert.ok(/once per command/.test(t.note()) && !/refused/.test(t.note()), t.note());
  });
  test("not typed: the reason is given", async () => {
    let r = typer(null); r.t.data(SUDO); await sleep(500); assert.ok(!r.sent.length && /could not confirm that sudo or su itself was waiting/.test(r.t.note()));
    r = typer(ssh("root@lab1"), ""); r.t.data(SSH); await sleep(500); assert.ok(!r.sent.length && /did not type one/.test(r.t.note()));
    r = typer(null, "", ""); r.t.data(SUDO); await sleep(150); assert.equal(r.t.note(), "", "no saved password: nothing to say");
  });
  test("a check that fails, or text that moves on during it, types nothing", async () => {
    let r = typer(() => { throw new Error("x"); }); r.t.data(SUDO); await sleep(500); assert.equal(r.sent.length, 0);
    r = typer(async () => { await sleep(150); return sudo; }); r.t.data(SUDO); await sleep(5); r.t.data("\r\nHello, type your name: "); await sleep(500); assert.equal(r.sent.length, 0);
  });
  test("a program that starts to wait just after its prompt is still found", async () => { let n = 0; const { t, sent } = typer(() => (++n > 3 ? sudo : null)); t.data("[sudo] pass"); t.data("word for me: "); await sleep(500); assert.equal(sent.length, 1); });
  test("the app uses the check, and nothing else types the password", () => {
    const r = (f) => readFileSync(new URL("../../" + f, import.meta.url), "utf8"), main = r("main.js"), app = r("renderer/app.js");
    assert.ok(main.includes("waiting: () => ttyProc.waiting(p.pid)") && main.includes("typer.data(d);") && main.includes("typer.note()")); assert.equal(main.split("p.write(autopass").length, 1);
    assert.equal(app.split('"s_auto_pass_hosts", "")').length, 7); assert.ok(r("preload.js").includes("autopass, passHosts })")); assert.ok(app.includes('id="autopasshosts"'));
  });
});
