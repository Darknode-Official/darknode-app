// The Assistant's saved password is typed only at local sudo/su prompts, and at ssh
// prompts for the servers the user listed.
import { test, group, assert } from "../harness.mjs";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const A = createRequire(import.meta.url)("../../lib/secret/autopass.js");
const SSH = "Warning: Permanently added 'lab1'.\r\nroot@lab1's password: ", KBD = "(root@lab1) Password: ";

group("secret.autopass: where the saved password goes", () => {
  test("ssh: never without a listed server", () => {
    for (const h of ["", [], "root@lab2", "lab1", "admin@lab1", undefined]) for (const p of [SSH, KBD]) assert.notOk(A.mayType("ssh root@lab1 id", p, h), String(h));
  });
  test("ssh: typed for a listed server, in both of ssh's prompt forms", () => {
    for (const p of [SSH, KBD]) { assert.ok(A.mayType("ssh root@lab1 id", p, "x@y\nroot@lab1")); assert.ok(A.mayType("scp a ROOT@LAB1:/tmp", p, "Root@Lab1")); }
    assert.ok(A.mayType("ssh root@10.0.0.5", "root@10.0.0.5's password: ", "root@10.0.0.5"));
  });
  test("another server cannot ask for a listed server's password", () => {
    for (const c of ["ssh evil", "ssh root@lab10", "ssh lab1.evil.example", "ssh notlab1"]) assert.notOk(A.mayType(c, SSH, "root@lab1"), c);
  });
  test("a server cannot get it with a sudo or plain prompt", () => {
    for (const c of ["ssh lab1", "ssh -t root@lab1 sudo id", "sudo ssh lab1", "nc evil 23; sudo id", "/usr/bin/ssh lab1 su", "telnet evil; su", "sudo -u bob ssh evil", "sudo -E env A=1 ssh evil", "sudo timeout 60 /usr/bin/ssh evil", "sh -c 'ssh evil'; sudo id", "cd /x && ssh evil && sudo id", "true;ssh evil;sudo id"])
      for (const p of ["Password: ", "[sudo] password for root: "]) assert.notOk(A.mayType(c, p, "root@lab1"), c + " / " + p);
  });
  test("sudo and su on this computer still work", () => {
    assert.ok(A.mayType("sudo timeout 60 tcpdump -i vboxnet0", "[sudo] password for me: ", "")); assert.ok(A.mayType("su -c id", "Password: ", "")); assert.ok(A.mayType("cd x && sudo -k id", "a\r\n\x1b[1m[sudo] password for me: \x1b[0m", ""));
  });
  test("naming ssh is not running it", () => {
    for (const c of ["sudo systemctl restart ssh", "sudo apt install -y rsync curl", "sudo cat /etc/ssh/sshd_config", "sudo docker ps", "ls ~/.ssh; sudo id", "grep ssh f | sudo tee g"]) assert.ok(A.mayType(c, "[sudo] password for me: ", ""), c);
  });
  test("other prompts get nothing", () => {
    for (const [c, p] of [["cat f", "Password: "], ["./summary.sh", "Password: "], ["ssh lab1", "Enter passphrase for key '/home/t/k': "], ["sudo x", "Enter the password of your bank: "], ["sudo x", "the password: is"], ["mysql -p", "Enter password: "]]) assert.notOk(A.mayType(c, p, "root@lab1"), c);
  });
  test("the list keeps only user@host", () => assert.deepEqual(A.parseHosts("a@b, c@D.e\n junk;a@b 'x@y"), ["a@b", "c@d.e"]));
  test("the app passes the list, and the old catch-all prompt match is gone", () => {
    const r = (f) => readFileSync(new URL("../../" + f, import.meta.url), "utf8"), main = r("main.js"), app = r("renderer/app.js");
    assert.ok(main.includes("autoPass.mayType(command, tail, passHosts)") && !/\[Pp\]assphrase/.test(main)); assert.equal(main.split("p.write(autopass").length, 2);
    assert.equal(app.split('"s_auto_pass_hosts", "")').length, 7); assert.ok(r("preload.js").includes("autopass, passHosts })")); assert.ok(app.includes('id="autopasshosts"'));
  });
});
