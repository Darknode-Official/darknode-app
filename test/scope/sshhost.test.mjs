// SSH host keys for the Assistant: ask on the first connection, block a changed key, and
// refuse commands that go around the check. The ssh texts are real OpenSSH 9.6 output.
import { test, group, assert } from "../harness.mjs";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const S = createRequire(import.meta.url)("../../lib/scope/sshhost.js");

const NEW = "\rThe authenticity of host 'web1 (192.0.2.7)' can't be established.\r\nED25519 key fingerprint is SHA256:WlKNNDSn4Ayj6Xhz2xrveCqNjQg4kwWKj6oj/X6XAdo.\r\nThis key is not known by any other names.\r\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ";
const OLD = "@@@@@@@@@@@\r\r\n@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\r\n@@@@@@@@@@@\r\r\nIT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\r\r\nThe fingerprint for the ED25519 key sent by the remote host is\r\nSHA256:6ssFC+h3baLL7ETUQ5dESoaC2KWqiKKfQ6dyTvhbSWQ.\r\r\nOffending ED25519 key in /home/t/.ssh/known_hosts:1\r\r\n  remove with:\r\r\n  ssh-keygen -f '/home/t/.ssh/known_hosts' -R '[192.0.2.7]:22'\r\r\n";
const STRICT = OLD + "Host key for [192.0.2.7]:22 has changed and you have requested strict checking.\r\r\nHost key verification failed.\r\r\n";
const LAX = OLD + "Password authentication is disabled to avoid man-in-the-middle attacks.\r\r\n";
const tick = () => new Promise((r) => setTimeout(r, 0));
const make = (answer) => { const log = [], g = S.createHostKeyGuard({ ask: async (k) => { log.push("ask " + k.host + " " + k.type + " " + k.fingerprint); return typeof answer === "function" ? answer() : answer; }, write: (t) => log.push("write " + t.trim()), stop: () => log.push("stop"), waiting: (on) => log.push("wait " + on) }); return { g, log }; };

group("scope.sshhost: SSH host keys", () => {
  test("a new key is shown with its fingerprint, and only the user's yes connects", async () => {
    const { g, log } = make(true); g.data(NEW); await tick();
    assert.deepEqual(log, ["wait true", "ask web1 (192.0.2.7) ED25519 SHA256:WlKNNDSn4Ayj6Xhz2xrveCqNjQg4kwWKj6oj/X6XAdo", "wait false", "write yes"]);
    assert.equal(g.note(), "");
  });
  test("cancel, a closed dialog or a failed dialog sends no, and the Assistant is told", async () => {
    for (const a of [false, undefined, 1, () => { throw new Error("x"); }]) { const { g, log } = make(a); g.data(NEW); await tick(); assert.equal(log.at(-1), "write no"); assert.ok(/did not trust the SSH key of web1/.test(g.note())); }
  });
  test("nothing is typed before the user answers, and the prompt is asked once", async () => {
    let go; const { g, log } = make(() => new Promise((r) => { go = r; }));
    g.data(NEW); await tick(); g.data(" "); await tick();
    assert.equal(log.filter((x) => x.startsWith("ask")).length, 1); assert.notOk(log.some((x) => x.startsWith("write")));
    go(true); await tick(); assert.equal(log.at(-1), "write yes");
  });
  test("a prompt split over many chunks, with colours, after long output, is still read", async () => {
    const { g, log } = make(true); g.data("x".repeat(90000) + "\n"); for (const c of NEW.replace("ED25519", "\x1b[1mED25519\x1b[0m")) g.data(c); await tick();
    assert.equal(log.at(-1), "write yes");
  });
  test("two servers in one command are two questions", async () => {
    const { g, log } = make(true); g.data(NEW); await tick(); g.data("yes\r\n" + NEW.replace("web1", "web2")); await tick();
    assert.equal(log.filter((x) => x.startsWith("ask")).length, 2);
  });
  test("a different kind of key already remembered is pointed out", () => {
    const k = S.readHostKey(NEW.replace("can't be established.", "can't be established\r\nbut keys of different type are already known for this host."));
    assert.ok(k.otherKeys); assert.ok(/different kind of key/.test(S.askDialog(k).detail)); assert.notOk(/different kind/.test(S.askDialog(S.readHostKey(NEW)).detail));
  });
  test("a changed key stops the command, under strict and relaxed ssh settings", () => {
    for (const t of [STRICT, LAX]) {
      const { g, log } = make(true); g.data(t); g.data("more");
      assert.deepEqual(log, ["stop"]); const k = g.changed();
      assert.equal(k.host, "[192.0.2.7]:22"); assert.equal(k.fingerprint, "SHA256:6ssFC+h3baLL7ETUQ5dESoaC2KWqiKKfQ6dyTvhbSWQ");
      assert.ok(/Darknode blocked this connection/.test(g.note()) && g.note().includes(k.fingerprint)); assert.ok(S.changedDialog(k).detail.includes(k.fingerprint));
    }
  });
  test("a name key that differs from the address key counts as changed", () => {
    const { g, log } = make(true); g.data("Warning: the ED25519 host key for 'web1' differs from the key for the IP address '192.0.2.7'\r\nOffending key for IP in /x:3\r\nAre you sure you want to continue connecting (yes/no)? ");
    assert.deepEqual(log, ["stop"]); assert.equal(g.changed().host, "web1");
  });
  test("other yes/no questions are not answered; an unreadable ssh question gets no", async () => {
    let r = make(true); r.g.data("Remove everything (yes/no)? "); await tick(); assert.deepEqual(r.log, []);
    r = make(true); r.g.data("Are you sure you want to continue connecting (yes/no)? "); await tick(); assert.deepEqual(r.log, ["write no"]);
  });
  test("the safe button is the default, and only a plain server name goes into a command to copy", () => {
    const d = S.askDialog(S.readHostKey(NEW)); assert.equal(d.buttons[d.defaultId], "Cancel"); assert.equal(d.buttons[d.cancelId], "Cancel"); assert.equal(d.buttons[1], "Trust and connect");
    assert.ok(S.changedDialog({ host: "web1", type: "", fingerprint: "" }).detail.includes('ssh-keygen -R "web1"'));
    assert.notOk(S.changedDialog({ host: 'x"; rm -rf ~ #', type: "", fingerprint: "" }).detail.includes("ssh-keygen"));
  });
  test("commands that switch the check off or edit remembered keys are refused", () => {
    for (const c of ["ssh -o StrictHostKeyChecking=no h", "ssh -oStrictHostKeyChecking=accept-new h", "ssh -o 'stricthostkeychecking no' h", "scp -o UserKnownHostsFile=/dev/null a h:", 'GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=off" git pull', "SSH_ASKPASS=/tmp/y SSH_ASKPASS_REQUIRE=force ssh h",
      "ssh-keygen -R web1", "ssh-keygen -f ~/.ssh/known_hosts -R web1", "ssh-keyscan h >> ~/.ssh/known_hosts", "rm ~/.ssh/known_hosts", "sed -i 3d ~/.ssh/known_hosts", "ssh-keyscan h | tee -a ~/.ssh/known_hosts"]) assert.ok(S.sshBypass(c), c);
    for (const c of ["ssh h uptime", "ssh -o StrictHostKeyChecking=yes h", "ssh -o StrictHostKeyChecking=ask h", "ssh-keygen -lf k.pub", "ssh-keygen -t ed25519 -f k", "cat ~/.ssh/known_hosts", "grep -rn known_hosts src 2>/dev/null", "ls -la", "git pull"]) assert.equal(S.sshBypass(c), "", c);
  });
  test("a separate settings file for ssh, scp, sftp or git's ssh is refused", () => {
    for (const c of ["ssh -F cfg root@good.example", "ssh -Fcfg h", "ssh -vF cfg h", "ssh -p 22 -F cfg h", "ssh h -F cfg id", "ssh \"-F\" cfg h", "ssh -\"F\" cfg h", "s\\sh -F cfg h", "ssh \\\n -F cfg h", "ssh 2>/dev/null -F cfg h", "ssh &>log -F cfg h", "ssh $OPTS h -F cfg", "'ssh' -F /dev/null h", "/usr/bin/ssh -F cfg h",
      "scp -F cfg a h:", "scp -P 22 -rF cfg a h:", "sftp -F cfg h", "C:\\Windows\\System32\\OpenSSH\\ssh.exe -F cfg h",
      "cd /x && ssh -F cfg h", "sudo -u me ssh -F cfg h", "timeout 5 ssh -F cfg h", "echo h | xargs ssh -F cfg", "sh -c 'ssh -F cfg h'", "bash -c \"sh -c 'ssh -F cfg h'\"", "echo \"$(ssh -F cfg h)\"", "rsync -e 'ssh -F cfg' a h:", "rsync -e'ssh -F cfg' a h:",
      "git -c core.sshCommand='ssh -F cfg' pull", "git -c core.sshcommand=ssh\\ -F\\ cfg pull", "git config --global core.sshCommand 'ssh -F cfg'", "git config core.sshCommand \"/opt/myssh -v -F cfg\"", "git clone --config=core.sshCommand='ssh -Fcfg' h:r", "GIT_SSH_COMMAND='ssh -F cfg' git pull", "export GIT_SSH_COMMAND=\"$MYSSH -F cfg\"; git pull"]) assert.ok(/-F/.test(S.sshBypass(c)), c);
    for (const c of ["ssh h grep -F x f", "ssh -p 22 h ls -F", "ssh -oForwardAgent=no h", "ssh -o ForwardAgent=no h", "ssh -i Fkey h", "ssh -L 1:F:2 h", "ssh h 'ls -F /'", "scp -i Fkey a h:", "scp Ffile h:", "grep ssh -F notes", "ls /etc/ssh -F", "grep -F ssh notes", "journalctl -u ssh -F PRIORITY", "curl -F a=@ssh https://x.example", "ssh-keygen -F web1", "ssh h; tail -F log", "GIT_SSH_COMMAND='ssh -i k -o ForwardAgent=no' git pull", "git config core.sshCommand 'ssh -i k'", "git config core.sshCommand; grep -F x y", "echo \"it's\"", "echo 'open"]) assert.equal(S.sshBypass(c), "", c);
  });
  test("the file writer cannot do it either", () => {
    assert.ok(S.sshFileBypass("/home/t/.gitconfig", "[core]\n\tsshCommand = ssh -F cfg\n")); assert.ok(S.sshFileBypass("/r/.git/config", "[core]\n\tsshCommand = \"ssh -F cfg\"\n")); assert.equal(S.sshFileBypass("/home/t/.gitconfig", "[user]\n\tname = t\n"), "");
    assert.ok(S.sshFileBypass("/home/t/.ssh/known_hosts", "x")); assert.ok(S.sshFileBypass("C:\\Users\\t\\.ssh\\known_hosts2", "x")); assert.ok(S.sshFileBypass("/home/t/.ssh/config", "Host *\n  StrictHostKeyChecking no\n"));
    assert.equal(S.sshFileBypass("/home/t/.ssh/config", "Host a\n  Port 22\n"), ""); assert.equal(S.sshFileBypass("/home/t/notes.md", "StrictHostKeyChecking no"), "");
  });
  test("main.js uses it: no automatic yes, checked before the command runs, and for file writes", () => {
    const main = readFileSync(new URL("../../main.js", import.meta.url), "utf8");
    assert.notOk(/write\("yes/.test(main)); const h = main.indexOf('ipcMain.handle("agent:exec"'), b = main.slice(h, main.indexOf("const agentExecRun", h));
    assert.ok(b.indexOf("sshHost.sshBypass(a.command)") > 0 && b.indexOf("sshHost.sshBypass(") < b.indexOf("agentExecRun("));
    assert.ok(main.includes("sshHost.createHostKeyGuard(") && main.includes("guard.data(d)") && main.includes("sshHost.sshFileBypass(file, data)"));
  });
});
