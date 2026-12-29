// Guards for lib/anthropic.js request-body assembly against malformed turns.
import { test, group, assert } from "./harness.mjs";
import A from "../lib/anthropic.js";

const { toAnthropicBody, mergeTurns } = A;

group("anthropic: a user's own key gets a request current models accept", () => {
  const model = (m) => toAnthropicBody({ model: m, messages: [{ role: "user", content: "hi" }] }).model;
  test("the default and the retired models map to served ones; other ids pass through", () => {
    for (const m of ["", "llama3", "sonnet", "claude-sonnet-4-5", "claude-sonnet-4-5-20250929"]) assert.equal(model(m), "claude-sonnet-5-6", m);
    for (const m of ["opus", "claude-opus-4-1", "claude-opus-4-1-20250805"]) assert.equal(model(m), "claude-opus-5-6", m);
    assert.equal(model("claude-fable-5-2"), "claude-fable-5-2");
  });
  test("temperature is never sent", () => {
    assert.ok(!("temperature" in toAnthropicBody({ model: "claude", messages: [], options: { temperature: 0.2 } })));
  });
});

group("anthropic: a malformed turn does not crash body assembly", () => {
  test("mergeTurns skips null/undefined entries", () => {
    const out = mergeTurns([null, { role: "user", content: "hi" }, undefined, { role: "user", content: "there" }]);
    assert.equal(out.length, 1, "the two user turns merge into one");
    assert.equal(out[0].role, "user");
    assert.equal(out[0].content, "hi\n\nthere");
  });
  test("toAnthropicBody skips a null message rather than dereferencing it", () => {
    const body = toAnthropicBody({ messages: [null, { role: "user", content: "hello" }] });
    assert.equal(body.messages.length, 1);
    assert.equal(body.messages[0].content, "hello");
  });
});
