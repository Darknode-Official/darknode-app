// What the home chat sends to "Darknode AI" (Google's free Gemini service).
import { test, group, assert } from "./harness.mjs";
import { readFileSync } from "node:fs";
import G from "../renderer/gemini-notice.js";

const DAI = { kind: "cloud" }, LOCAL = { kind: "local" }, FABLE = { kind: "cloud", claude: true };
const history = [
  { role: "system", content: "sys" },
  { role: "user", content: "what is in notes.txt?" },
  { role: "user", content: 'Tool result for read_file:\n{"content":"SECRET-A"}' },
  { role: "user", content: 'Tool result for read_file:\n{"content":"SHARED-B"}', gemini: true },
];

group("home chat: tool results reach Gemini only with the user's agreement", () => {
  test("only Darknode AI counts as Gemini", () => {
    assert.deepEqual([DAI, LOCAL, FABLE, undefined].map(G.isGemini), [true, false, false, false]);
  });
  test("a result the user did not agree to share is held back; an agreed one is sent", () => {
    const out = G.outgoing(history, DAI), text = JSON.stringify(out);
    assert.ok(!text.includes("SECRET-A") && text.includes("SHARED-B"));
    assert.equal(out[2].content, "The result of an earlier read_file call was not shared with this model.");
    assert.equal(out[1].content, "what is in notes.txt?");
    assert.deepEqual(out.map((m) => m.toolResult), [undefined, undefined, undefined, { gemini: true }], "only the agreed result carries the marker the server requires");
  });
  test("local models and the user's own Claude key get every result, and no extra fields", () => {
    for (const m of [LOCAL, FABLE]) {
      const out = G.outgoing(history, m);
      assert.ok(JSON.stringify(out).includes("SECRET-A"));
      assert.ok(out.every((x) => Object.keys(x).join() === "role,content"));
    }
  });
  test("the packaged website, when present, has the same notice", () => {
    let web; try { web = readFileSync(new URL("../web/js/core/ai-notice.js", import.meta.url), "utf8"); } catch (_) { return; }
    assert.ok(web.includes(G.NOTICE));
  });
});
