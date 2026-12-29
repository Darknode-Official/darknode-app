// What the home chat may send to "Darknode AI", which answers with Google's free Gemini
// service. Google may use what it gets, so a tool result from this computer goes there only
// after the user agreed to that call. Pure logic: a browser <script> and a CommonJS module.
(function (root) {
  "use strict";
  // Same wording as the website (public/js/core/ai-notice.js).
  const NOTICE = "Google may use what you send to Gemini to improve its products, and its reviewers may read it. Don't enter passwords, customer data or anything confidential.";
  const isGemini = (model) => !!model && model.kind === "cloud" && !model.claude;
  // Chats saved by older versions have no flag, so results are recognised by their first line.
  const toolName = (m) => { const x = m && m.role === "user" && /^Tool result for (\S+):\n/.exec(String(m.content || "")); return x ? x[1] : ""; };
  // The messages as sent. Results the user did not agree to share with Gemini are held back.
  const outgoing = (history, model) => history.map((m) => {
    const name = isGemini(model) && !m.gemini && toolName(m);
    return { role: m.role, content: name ? "The result of an earlier " + name + " call was not shared with this model." : m.content };
  });
  const api = { NOTICE, isGemini, outgoing };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.DN_GEMINI = api;
})(typeof window !== "undefined" ? window : globalThis);
