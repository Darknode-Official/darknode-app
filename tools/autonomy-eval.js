#!/usr/bin/env node
// Darknode autonomy eval harness (B10).
// Replicates the app's structured agent loop headlessly and measures success rate per model
// on defensive goals against THIS machine. Dev tool — not bundled in the app.
//
//   node tools/autonomy-eval.js                     # default models
//   node tools/autonomy-eval.js hermes3 dolphin3    # specific models
//
// Requires Ollama running locally. Runs REAL read-only commands on this machine. As in the
// app, a command that names a host other than this machine is not run (lib/scope/hosts.js
// finds the hosts, lib/ownership.js decides; the eval has no verified domains).
const http = require("http");
const { execSync } = require("child_process");
const { hostsInToolCall } = require("../lib/scope/hosts");
const { createOwnership, memoryStore } = require("../lib/ownership");

const MODELS = process.argv.slice(2).length ? process.argv.slice(2) : ["hermes3", "dolphin3", "llama3.1"];
const MAX_STEPS = 12;
const own = createOwnership({ store: memoryStore() });

const STEP_SCHEMA = { type: "object", properties: { thought: { type: "string" }, action: { type: "string", enum: ["tool", "final"] }, tool: { type: "string" }, args: { type: "object" }, final: { type: "string" } }, required: ["thought", "action"] };
const SYS = "You are Darknode, an autonomous defensive-security agent on the user's OWN machine. You audit and harden this machine; you do not attack anything. ACT with tools; never merely advise. Read-only commands only, no sudo. Tools: run_command, finish. Respond with ONE JSON object: {thought, action:'tool'|'final', tool, args, final}. To run a command: action='tool', tool='run_command', args={command:'...'}. When done: action='final' with a short summary citing real output.";

// Goals with an objective success predicate over the full transcript of tool outputs.
const GOALS = [
  { name: "listeners", goal: "List the TCP ports this machine is listening on and the processes behind them, then finish.", ok: (t) => /\bLISTEN\b/.test(t) },
  { name: "sshd-audit", goal: "Report this machine's SSH server settings for PermitRootLogin and PasswordAuthentication from /etc/ssh/sshd_config, or say the file does not exist, then finish.", ok: (t) => /PermitRootLogin|PasswordAuthentication|No such file/i.test(t) },
];

// Hosts the command names that are not this machine (no verified domains here).
async function foreign(cmd) {
  const out = [];
  for (const h of hostsInToolCall("run_command", { command: cmd })) { const r = await own.check(h); if (!r.allow) out.push(h); }
  return out;
}

function chat(model, messages) {
  return new Promise((resolve, reject) => {
    const body = JSON.stringify({ model, stream: false, format: STEP_SCHEMA, options: { temperature: 0.2, num_ctx: 16384 }, keep_alive: "30m", messages });
    const req = http.request({ host: "127.0.0.1", port: 11434, path: "/api/chat", method: "POST", headers: { "Content-Type": "application/json" } }, (res) => { let d = ""; res.on("data", (c) => (d += c)); res.on("end", () => { try { resolve(JSON.parse(d).message.content || ""); } catch (e) { reject(e); } }); });
    req.on("error", reject); req.write(body); req.end();
  });
}
function run(cmd) { try { return execSync(cmd + " 2>&1", { timeout: 120000 }).toString(); } catch (e) { return (e.stdout ? e.stdout.toString() : "") + (e.stderr ? e.stderr.toString() : "") || e.message; } }

async function runGoal(model, g) {
  const messages = [{ role: "system", content: SYS }, { role: "user", content: "GOAL: " + g.goal }];
  let transcript = "", steps = 0;
  for (let i = 0; i < MAX_STEPS; i++) {
    let raw; try { raw = await chat(model, messages); } catch (_) { break; }
    let o; try { o = JSON.parse(raw); } catch (_) { messages.push({ role: "tool", name: "format", content: "Reply with valid schema JSON." }); continue; }
    messages.push({ role: "assistant", content: raw });
    if (o.action === "final") break;
    const cmd = o.tool === "run_command" && o.args && o.args.command;
    if (!cmd) { messages.push({ role: "tool", name: "format", content: "Use run_command with args.command." }); continue; }
    steps++;
    const away = await foreign(cmd);
    const out = away.length ? "refused: " + away.join(", ") + " is not this machine" : run(cmd);
    transcript += "\n$ " + cmd + "\n" + out;
    messages.push({ role: "tool", name: "run_command", content: JSON.stringify({ output: out.slice(0, 3000) }) });
    if (g.ok(transcript)) break;
  }
  return { pass: g.ok(transcript), steps };
}

(async () => {
  console.log("Autonomy eval — this machine, " + MAX_STEPS + " steps/goal\n");
  const rows = [];
  for (const model of MODELS) {
    for (const g of GOALS) {
      process.stdout.write("  " + model + " / " + g.name + " ... ");
      let r; try { r = await runGoal(model, g); } catch (e) { r = { pass: false, steps: 0 }; }
      console.log(r.pass ? "PASS (" + r.steps + " steps)" : "FAIL");
      rows.push({ model, goal: g.name, pass: r.pass, steps: r.steps });
    }
  }
  console.log("\n=== summary ===");
  for (const m of MODELS) { const mine = rows.filter((x) => x.model === m); const p = mine.filter((x) => x.pass).length; console.log("  " + m + ": " + p + "/" + mine.length + " passed"); }
})();
