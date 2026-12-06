// Agent scope guard: which hosts a tool call names (lib/scope/hosts.js). The renderer
// asks the ownership checker about each one and needs approval for any it refuses.
import { test, group, assert } from "../harness.mjs";
import H from "../../lib/scope/hosts.js";
import O from "../../lib/ownership.js";

const { hostsInText, hostsInToolCall } = H;
const has = (text, host) => hostsInText(text).includes(host);

group("scope.hosts: found in shell commands", () => {
  test("hostnames, not only IPv4 literals", () => {
    assert.ok(has("nmap -sV example.com", "example.com"));
    assert.ok(has("dig +short example.org TXT", "example.org"));
    assert.ok(has("curl -s https://user@shop.example.com:8443/a?b", "shop.example.com"));
    assert.ok(has("ssh root@10.0.0.5", "10.0.0.5"));
    assert.ok(has("ssh admin@nas", "nas"));
    assert.ok(has("scp f.txt git@github.com:org/repo", "github.com"));
    assert.ok(has("echo darknode.ai", "darknode.ai"));
  });
  test("single-label names are hosts when a network command takes them", () => {
    assert.ok(has("curl intranet | grep title", "intranet"));
    assert.ok(has("sudo nmap -sS -p 22,80 printer && echo done", "printer"));
    assert.notOk(has("curl intranet | grep title", "title"));
  });
  test("ranges, lists and numeric forms are returned whole so the checker refuses them", () => {
    assert.ok(has("nmap 192.168.1.20,21", "192.168.1.20,21"));
    assert.ok(has("nmap 192.168.1.20-254", "192.168.1.20-254"));
    assert.ok(has("nmap 192.168.1.*", "192.168.1.*"));
    assert.ok(has("nmap 10.0.0.0/24", "10.0.0.0/24"));
    assert.ok(has("nmap -6 ::1/64", "::1/64"));
    assert.ok(has("wget 0127.0.0.1", "0127.0.0.1"));
    assert.ok(has("ping 134744072", "134744072"));
    assert.ok(has("ping 10.1", "10.1"));
  });
  test("IPv6 literals", () => {
    assert.ok(has("ping -c1 [::1]", "[::1]"));
    assert.ok(has("curl http://[2001:db8::1]:8080/x", "[2001:db8::1]"));
  });
});

group("scope.hosts: not fooled by files and code", () => {
  test("file names, paths, flags and code are not hosts", () => {
    assert.deepEqual(hostsInText("cat README.md package.json"), []);
    assert.deepEqual(hostsInText("python3 -c \"import os.path; print(console.log)\""), []);
    assert.deepEqual(hostsInText("ls -la; cat /etc/hosts"), []);
    assert.deepEqual(hostsInText("git status && npm test"), []);
    assert.deepEqual(hostsInText("nmap -sV -oN scan.txt 127.0.0.1"), ["127.0.0.1"]);
    assert.deepEqual(hostsInText("python3 -m http.server 8000"), []);
  });
  test("but a host with a file-like TLD inside a network command still counts", () => {
    assert.ok(has("nmap evil.sh", "evil.sh"));
  });
});

group("scope.hosts: tool calls", () => {
  test("local-only tools name no host even when their text does", () => {
    assert.deepEqual(hostsInToolCall("write_file", { path: "notes.md", content: "scan evil.com later" }), []);
    assert.deepEqual(hostsInToolCall("read_file", { path: "/etc/hosts" }), []);
  });
  test("the target argument of a network tool is a host even as one word", () => {
    assert.deepEqual(hostsInToolCall("nmap_scan", { target: "intranet", ports: "22,80", flags: "-sT" }), ["intranet"]);
    assert.deepEqual(hostsInToolCall("http_request", { method: "GET", url: "https://a.b.example.com/x", headers: { "User-Agent": "Mozilla" } }), ["a.b.example.com"]);
    assert.deepEqual(hostsInToolCall("whois", { query: "example.com" }), ["example.com"]);
  });
  test("run_command and unknown tools are scanned", () => {
    assert.deepEqual(hostsInToolCall("run_command", { command: "curl https://example.net/" }), ["example.net"]);
    assert.deepEqual(hostsInToolCall("mcp__x__fetch", { url: "https://example.net/" }), ["example.net"]);
  });
});

group("scope.hosts + ownership: what needs approval", () => {
  const IFS = { lo: [{ address: "127.0.0.1", netmask: "255.0.0.0", family: "IPv4" }], vboxnet0: [{ address: "192.168.56.1", netmask: "255.255.255.0", family: "IPv4" }] };
  const own = O.createOwnership({ store: O.memoryStore({ tokens: { "example.com": "tok" }, verified: { "example.com": { method: "dns", at: Date.now() } } }), interfaces: IFS,
    resolveTxt: async (n) => { if (n === "_darknode-verify.example.com") return [["darknode-verify=tok"]]; throw new Error("ENODATA"); }, fetchText: async () => ({ status: 404, body: "" }) }); // proof looked up live
  const refused = async (name, args) => { const out = []; for (const h of hostsInToolCall(name, args)) if (!(await own.check(h)).allow) out.push(h); return out; };
  test("this machine, the VM network and verified domains run; anything else asks", async () => {
    assert.deepEqual(await refused("run_command", { command: "nmap -sV localhost 192.168.56.101 www.example.com" }), []);
    assert.deepEqual(await refused("run_command", { command: "nmap -sV shop.other.org" }), ["shop.other.org"]);
    assert.deepEqual(await refused("run_command", { command: "curl intranet" }), ["intranet"]);
    assert.deepEqual(await refused("run_command", { command: "nmap 192.168.56.1-254" }), ["192.168.56.1-254"]);
  });
});
