// The Assistant's shell commands get the scanner's gate in the main process
// (lib/scope/cmdgate.js): which scanning tool a command runs, and at which hosts.
import { test, group, assert } from "../harness.mjs";
import G from "../../lib/scope/cmdgate.js";

const { activeProbe } = G;
const probe = (c) => activeProbe(c);

group("scope.cmdgate: active tools in agent commands", () => {
  test("commands that run no scanner pass untouched", () => {
    for (const c of ["ls -la", "npm test", "curl -I https://example.com", "dig example.com", "git status", "", null])
      assert.equal(probe(c), null, String(c));
  });

  test("a tool name used as text is not a run", () => {
    for (const c of ["grep nmap README.md", "cat nmap.txt", "which ffuf", "apt install nmap", "man hydra", "echo nmap | grep x"])
      assert.equal(probe(c), null, c);
  });

  test("the tool is found after wrappers, paths, pipes and inside sh -c", () => {
    const cases = [
      ["sudo nmap 127.0.0.1", "nmap"],
      ["timeout 60 sudo nmap -Pn scanme.org", "nmap"],
      ["sudo -u bob nmap x.org", "nmap"],
      ["/usr/bin/nmap -sV example.com", "nmap"],
      ["FOO=1 nikto -h target.example.net", "nikto"],
      ["echo hi | xargs ffuf -u http://10.0.0.5/FUZZ -w list.txt", "ffuf"],
      ["sh -c \"gobuster dir -u https://shop.example.org -w words.txt\"", "gobuster"],
      ["python3 dirsearch.py -u http://a.b.com", "dirsearch"],
      ["testssl.sh mysite.com", "testssl"],
      ["docker run --rm instrumentisto/nmap example.com", "nmap"],
      ["ls; hydra -l admin -P pass.txt ssh://192.168.1.10", "hydra"],
    ];
    for (const [c, tool] of cases) { const p = probe(c); assert.ok(p, c); assert.equal(p.tool, tool, c); }
  });

  test("every target the command names is returned, and nothing else", () => {
    assert.deepEqual(probe("nmap -sV -p 1-1000 example.com").hosts, ["example.com"]);
    assert.deepEqual(probe("sh -c \"gobuster dir -u https://shop.example.org -w words.txt\"").hosts, ["shop.example.org"], "mode word is not a host");
    assert.deepEqual(probe("hydra -l admin -P pass.txt ssh://192.168.1.10").hosts, ["192.168.1.10"], "a flag value is not a host");
    assert.deepEqual(probe("python3 dirsearch.py -u http://a.b.com").hosts, ["a.b.com"], "the script name is not a host");
    assert.deepEqual(probe("nmap -oN out.txt 10.0.0.0/24").hosts, ["10.0.0.0/24"], "ranges stay whole so the checker refuses them");
    assert.deepEqual(probe("nmap bun.sh").hosts, ["bun.sh"], "a real .sh domain still counts");
  });

  test("single-word hosts still count, so a LAN name cannot slip past", () => {
    assert.deepEqual(probe("nmap fileserver").hosts, ["fileserver"]);
    assert.deepEqual(probe("hydra -l admin -P pass.txt printer ssh").hosts, ["printer"]);
    assert.deepEqual(probe("nmap localhost").hosts, ["localhost"]);
  });

  test("a target the gate cannot read gives no hosts (main refuses it)", () => {
    for (const c of ["nmap -iL targets.txt", "nmap $T", "ffuf -u \"$URL/FUZZ\" -w list.txt"]) {
      const p = probe(c); assert.ok(p, c); assert.equal(p.hosts.length, 0, c);
    }
  });
});
