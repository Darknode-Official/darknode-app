// Darknode agent scope guard: which hosts does a tool call name? (dual-env)
//
// The Assistant's tools run shell commands, HTTP requests and lookups. Before a call
// runs, the renderer asks lib/ownership.js (through the main process) about every
// host the call names; any host that is not this machine and not a verified domain
// needs the user's approval, in every permission mode. This module only finds the
// hosts. It is deliberately generous: a false positive costs one approval click, a
// miss lets a call reach a host nobody proved they own.
//
//   hostsInText(text, {net})    -> ["example.com", "10.0.0.5", "192.168.1.1-254", ...]
//   hostsInToolCall(name, args) -> the same, over every string in args ([] for local-only tools)
//
// Found: URLs (any scheme), user@host, IPv4 (ranges, lists, CIDRs and numeric forms are
// returned whole so the checker refuses them), IPv6, and names. A dotted name counts
// when its last label is a known TLD, or always inside a network command (nmap, curl,
// ssh...); a single-label name counts when it is an argument of a network command.
// Pure and dependency-free; loaded by the renderer as a plain script and by the tests
// through module.exports. It is a guard for an AI agent, not a sandbox: a command
// that builds a host name at run time (a script file, base64) is not seen here.
//
// Verified by test/scope/hosts.test.mjs.

(function (root, factory) {
  const api = factory();
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.DarknodeScope = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  // Tools that only touch local files, local git, the configured GitHub remote, local VMs
  // or the agent's own memory: nothing they do reaches the hosts named in their text.
  const LOCAL_TOOLS = new Set([
    "list_dir", "read_file", "write_file", "append_file", "apply_edit", "make_dir", "file_info", "move_file", "copy_file", "delete_path",
    "search_code", "repo_map", "find_symbol", "multi_edit", "apply_patch", "verify",
    "git_status", "git_diff", "git_log", "git_branches", "git_checkout", "git_commit", "create_branch", "git_commit_push", "git_pull",
    "github_list_issues", "github_create_issue", "github_create_pr", "github_comment",
    "read_more", "remember", "update_plan", "finish", "cve_search",
    "list_targets", "launch_target", "stop_target", "vm_list", "vm_start", "vm_stop", "vm_snapshot", "vm_restore", "vm_create", "screenshot_vm",
  ]);
  // Tools whose whole purpose is to reach a host: every host-like token counts.
  const NET_TOOLS = new Set(["nmap_scan", "http_request", "dns_lookup", "whois", "tls_cert", "subdomains", "download_file", "open_url", "net_capture"]);
  // Commands that reach the network.
  const NET_WORDS = new Set(("nmap masscan rustscan zmap curl wget http https httpie nc ncat netcat socat telnet ssh scp sftp rsync ftp lftp ping ping6 " +
    "traceroute tracepath mtr arping dig host nslookup drill whois openssl nikto nuclei httpx whatweb wafw00f gobuster ffuf feroxbuster dirb " +
    "dirsearch wfuzz sqlmap hydra medusa sslscan testssl testssl.sh sslyze subfinder amass dnsrecon dnsenum theharvester smbclient rpcclient " +
    "enum4linux snmpwalk snmpget ldapsearch mysql psql redis-cli mongo mongosh xfreerdp rdesktop vncviewer showmount mount.nfs").split(" "));
  const NET_PHRASES = /\bgit\s+(clone|fetch|ls-remote)\b|\bpython3?\s+-m\s+http\b|\bInvoke-WebRequest\b|\bTest-NetConnection\b/i;
  // Words that follow a network command but are not hosts (dig record types, curl/nmap verbs).
  const NOT_HOST_WORDS = new Set("a aaaa mx ns txt soa cname ptr srv caa any axfr ixfr dnskey ds tlsa https svcb get post put delete head options patch s_client x509 version".split(" "));

  // Country codes and common generic TLDs. Outside a network command a dotted token counts
  // as a host only when it ends in one of these, so code like os.path or console.log does not.
  const CC = "ac ad ae af ag ai al am ao aq ar as at au aw ax az ba bb bd be bf bg bh bi bj bm bn bo br bs bt bw by bz ca cc cd cf cg ch ci ck cl cm cn co cr cu cv cw cx cy cz de dj dk dm do dz ec ee eg er es et eu fi fj fk fm fo fr ga gb gd ge gf gg gh gi gl gm gn gp gq gr gs gt gu gw gy hk hm hn hr ht hu id ie il im in io iq ir is it je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc md me mg mh mk ml mm mn mo mp mq mr ms mt mu mv mw mx my mz na nc ne nf ng ni nl no np nr nu nz om pa pe pf pg ph pk pl pm pn pr ps pt pw py qa re ro rs ru rw sa sb sc sd se sg sh si sk sl sm sn so sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn to tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf ws ye yt za zm zw";
  const GENERIC = "com net org edu gov mil int info biz name pro mobi asia tel travel jobs cat coop aero museum xyz online site top app dev cloud tech store shop blog live news link click space website host hosting email systems network networks tools security software solutions services digital agency company group global world today media studio design consulting finance bank money capital ventures partners local localhost internal intranet lan corp home onion test example invalid arpa";
  const TLDS = new Set((CC + " " + GENERIC).split(/\s+/));
  // Country codes that are also everyday file extensions: README.md, setup.py, run.sh...
  const FILE_EXT = new Set(["md", "py", "sh", "pl", "rs", "so", "ps", "cc", "in", "am", "mk", "ml", "pm", "sc", "nu", "bz", "gz"]);
  // File extensions that are not hosts even inside a network command (nmap -oN scan.txt ...).
  const NOT_HOST_EXT = new Set("txt json xml html htm log csv out gnmap nmap js mjs cjs ts tsx jsx yml yaml toml conf cfg ini bak tmp pcap pcapng tar tgz png jpg jpeg gif svg pdf lst key pem crt der p12 pfx ovpn sql db sqlite lock env php asp aspx jsp c h cpp hpp go java rb lua kt zip server".split(" "));

  const V4ISH = /^\d+(?:\.[\d*,-]+){3}/;                    // 10.0.0.5, 10.0.0.1-254, 10.0.*.1, 10.0.0.1,2, 0127.0.0.1
  const V4 = /^(\d+(?:\.\d+){3})(?::\d{1,5})?(?:[/?#].*)?$/;  // one address, maybe :port or /path
  const V4CIDR = /^\d+(?:\.\d+){3}\/\d{1,2}$/;
  // Numeric forms that inet_aton turns into an address: 2130706433, 0x7f000001, 0177..., 127.1, 10.0.1
  const NUMERIC_IP = /^(0x[0-9a-f]+(?:\.0x[0-9a-f]+)*|0[0-7]+(?:\.[0-7]+)*|\d{6,}|\d+(?:\.\d+){1,2})$/i;
  const V6 = /^\[?(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f:.]+(?:%[\w.]+)?\]?(?::\d+)?(?:\/\d{1,3})?$/i;
  const NAME = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*\.([a-z][a-z0-9-]*[a-z0-9])\.?(?:[:/?#].*)?$/i;
  const LABEL = /^[a-z][a-z0-9-]*$/i;

  const bareName = (tok) => tok.replace(/[:/?#].*$/, "").replace(/\.$/, "").toLowerCase();
  const cmdName = (tok) => tok.replace(/^.*[\\/]/, "").toLowerCase();

  // `net`: inside a network command. `arg`: an argument of one (a bare word may be a host).
  function classify(tok, net, arg, out) {
    if (!tok) return;
    if (V4ISH.test(tok)) {
      const one = V4.exec(tok);
      out.add(one && !V4CIDR.test(tok) ? one[1] : tok.replace(/[?#].*$/, ""));
      return;
    }
    if (tok.indexOf(":") !== -1 && V6.test(tok)) {
      if (tok.indexOf("::") !== -1 || (tok.match(/:/g) || []).length >= 7) out.add(tok);
      return;
    }
    if (net && NUMERIC_IP.test(tok)) { out.add(tok); return; }
    const m = NAME.exec(tok);
    if (m) {
      const tld = m[1].toLowerCase();
      if (net ? !NOT_HOST_EXT.has(tld) : (TLDS.has(tld) && !FILE_EXT.has(tld))) out.add(bareName(tok));
      return;
    }
    if (arg && LABEL.test(bareName(tok)) && !NOT_HOST_WORDS.has(bareName(tok))) out.add(bareName(tok));
  }

  function hostsInText(text, opts) {
    const s = String(text == null ? "" : text);
    if (!s.trim()) return [];
    const toolNet = !!(opts && opts.net), toolArg = !!(opts && opts.arg);
    const out = new Set();
    // 1. URLs, any scheme: take the authority (after userinfo)
    const rest = s.replace(/\b[a-z][a-z0-9+.-]*:\/\/([^\s'"`<>()\\]*)/gi, (whole, auth) => {
      let a = auth.replace(/[/?#].*$/, "").replace(/^.*@/, "");
      if (a) {
        if (a[0] === "[") { const b = /^\[[^\]]+\]/.exec(a); out.add(b ? b[0] : a); }
        else out.add(a.replace(/:\d*$/, "").replace(/\.$/, "").toLowerCase());
      }
      return " ";
    });
    const phrase = NET_PHRASES.test(s);
    // 2. the rest, one shell segment at a time
    for (const seg of rest.split(/\r?\n|;|\|\|?|&&?/)) {
      let inNet = false; // seen a network command earlier in this segment
      for (let tok of seg.split(/[\s'"`<>(){}=]+/)) {
        tok = tok.replace(/^[,!?*]+/, "").replace(/[,.;!?)]+$/, "");
        if (!tok) continue;
        if (NET_WORDS.has(cmdName(tok))) { inNet = true; continue; }
        const net = toolNet || inNet || phrase;
        if (tok.indexOf("@") !== -1) { // user@host, user@host:/path, git@host:org/repo
          const after = tok.slice(tok.lastIndexOf("@") + 1);
          classify(after[0] === "[" ? after : after.replace(/[:/].*$/, ""), true, true, out);
          continue;
        }
        if (/^(\.{0,2}\/|~\/|-|\+)/.test(tok)) continue; // a path, a flag (a --flag=host value is split off above), a dig +option
        classify(tok, net, inNet || toolArg, out);
      }
    }
    return [...out].filter(Boolean);
  }

  function strings(v, acc, depth) {
    if (depth > 6 || v == null) return acc;
    if (typeof v === "string") acc.push(v);
    else if (Array.isArray(v)) v.forEach((x) => strings(x, acc, depth + 1));
    else if (typeof v === "object") Object.keys(v).forEach((k) => strings(v[k], acc, depth + 1));
    return acc;
  }

  // The argument that names the target of a network tool: read as a host even when it is one word.
  const TARGET_KEYS = new Set(["url", "target", "host", "hostname", "domain", "query", "rhosts", "address", "ip"]);

  function hostsInToolCall(name, args) {
    const n = String(name || "");
    if (LOCAL_TOOLS.has(n)) return [];
    const netTool = NET_TOOLS.has(n);
    const out = new Set();
    const a = args && typeof args === "object" ? args : { value: args };
    for (const k of Object.keys(a)) {
      const opts = netTool && TARGET_KEYS.has(k.toLowerCase()) ? { net: true, arg: true } : {};
      for (const s of strings(a[k], [], 0)) for (const h of hostsInText(s, opts)) out.add(h);
    }
    return [...out];
  }

  return { hostsInText, hostsInToolCall, LOCAL_TOOLS, NET_TOOLS };
});
