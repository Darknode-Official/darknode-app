// The Assistant's saved password is typed only into the real program that is waiting for
// it. test/secret/ttyproc.test.mjs checks how that program is found.
import { test, group, assert } from "../harness.mjs";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const A = createRequire(import.meta.url)("../../lib/secret/autopass.js");
const SSH = "Warning: Permanently added 'lab1'.\r\nroot@lab1's password: ", KBD = "(root@lab1) Password: ", SUDO = "[sudo] password for me: ";
const sudo = { pid: 8, kind: "sudo" }, su = { pid: 9, kind: "su" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

group("secret.autopass: where the saved password goes", () => {
  test("no real program waiting: never typed, whatever the text says", () => {
    for (const t of [SSH, KBD, SUDO, "Password: ", "doas (me@pc) password: "]) assert.notOk(A.mayType(null, t), t);
  });
  test("an ssh prompt never gets it, whatever is waiting", () => {
    for (const p of [SSH, KBD, "Enter passphrase for key '/home/t/k': "]) for (const w of [sudo, su, { pid: 7, kind: "ssh", target: "root@lab1" }]) assert.notOk(A.mayType(w, p), w.kind + " " + p);
    assert.notOk(A.mayType({ pid: 7, kind: "ssh" }, SUDO));
  });
  test("sudo and su get it only at their own prompt", () => {
    assert.ok(A.mayType(sudo, SUDO)); assert.ok(A.mayType(sudo, "x\r\n\x1b[1m[sudo: authenticate] Password: \x1b[0m")); assert.ok(A.mayType(su, "Password: "));
    for (const [w, t] of [[su, SUDO], [sudo, "Password for root@//evil/share: "], [sudo, "Enter the password of your bank: "], [su, "the password: is"], [{ kind: "constructor" }, SUDO]]) assert.notOk(A.mayType(w, t), t);
  });

  const typer = (found, password = "pw") => { const sent = []; const t = A.createTyper({ password, pause: 1, waiting: async () => (typeof found === "function" ? found() : found), write: (x) => sent.push(x) }); return { t, sent }; };
  test("typed once; asked again by the same program means it was refused, and the message says so", async () => {
    const { t, sent } = typer(sudo); t.data(SUDO); await sleep(150); assert.deepEqual(sent, ["pw\r"]); assert.equal(t.note(), "");
    t.data("\r\nSorry, try again.\r\n" + SUDO); await sleep(150); assert.equal(sent.length, 1);
    assert.ok(/was typed for this computer, and it was refused/.test(t.note()) && !/did not type/.test(t.note()), t.note());
  });
  test("a second program asking for the same password is not called a refusal", async () => {
    let pid = 1; const { t, sent } = typer(() => ({ pid, kind: "sudo" })); t.data(SUDO); await sleep(150); pid = 2; t.data("\r\nok\r\n" + SUDO); await sleep(150);
    assert.equal(sent.length, 1); assert.ok(/once per command/.test(t.note()) && !/refused/.test(t.note()), t.note());
  });
  test("not typed: the reason is given", async () => {
    let r = typer(null); r.t.data(SUDO); await sleep(500); assert.ok(!r.sent.length && /could not confirm that sudo or su itself was waiting/.test(r.t.note()));
    for (const pw of ["pw", ""]) { r = typer(sudo, pw); r.t.data(SSH); await sleep(150); assert.ok(!r.sent.length && /never types a password for ssh\. The user can set up an SSH key, or run this in their own terminal/.test(r.t.note()), r.t.note()); }
    r = typer(null, ""); r.t.data(SUDO); await sleep(150); assert.equal(r.t.note(), "", "no saved password: nothing to say");
  });
  test("a check that fails, or text that moves on during it, types nothing", async () => {
    let r = typer(() => { throw new Error("x"); }); r.t.data(SUDO); await sleep(500); assert.equal(r.sent.length, 0);
    r = typer(async () => { await sleep(150); return sudo; }); r.t.data(SUDO); await sleep(5); r.t.data("\r\nHello, type your name: "); await sleep(500); assert.equal(r.sent.length, 0);
  });
  test("a program that starts to wait just after its prompt is still found", async () => { let n = 0; const { t, sent } = typer(() => (++n > 3 ? sudo : null)); t.data("[sudo] pass"); t.data("word for me: "); await sleep(500); assert.equal(sent.length, 1); });
  test("the app uses the check, and nothing else types the password", () => {
    const r = (f) => readFileSync(new URL("../../" + f, import.meta.url), "utf8"), main = r("main.js"), app = r("renderer/app.js");
    assert.ok(main.includes("waiting: () => ttyProc.waiting(p.pid)") && main.includes("typer.data(d);") && main.includes("typer.note()")); assert.equal(main.split("p.write(autopass").length, 1);
    for (const f of [app, main, r("preload.js")]) assert.notOk(/autopasshosts|passHosts/.test(f));
    assert.ok(app.includes('localStorage.removeItem("s_auto_pass_hosts")')); assert.equal(app.split("s_auto_pass_hosts").length, 2, "only the line that deletes the old list");
  });
});
