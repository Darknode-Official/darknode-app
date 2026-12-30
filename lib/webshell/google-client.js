"use strict";
// The Google sign-in client a released app uses. The release build writes it next to
// this file from GitHub Actions secrets (scripts/write-google-client.mjs); it is
// gitignored, so no client is in source. Google treats a Desktop client's secret as
// public because it ships inside the app: loopback + PKCE protects the sign-in.
const fs = require("fs");
const path = require("path");

const FILE = path.join(__dirname, "google-client.json");
// Firebase only accepts an ID token from a client in its own Google Cloud project.
const PROJECT = "153127828172";
const ID_RE = new RegExp("^" + PROJECT + "-[a-z0-9]+\\.apps\\.googleusercontent\\.com$");

function readPackaged(file = FILE) {
  try { const c = JSON.parse(fs.readFileSync(file, "utf8")); return { clientId: c.clientId || "", clientSecret: c.clientSecret || "" }; } catch (_) { return { clientId: "", clientSecret: "" }; }
}

// Environment, then oauth.config.json, then the packaged client, then the Gmail client.
// An id and its secret always come from the same place.
function pickClient(env, cfg, packaged) {
  const options = [
    [env.DARKNODE_GOOGLE_CLIENT_ID, env.DARKNODE_GOOGLE_CLIENT_SECRET],
    [cfg.googleSignInClientId, cfg.googleSignInClientSecret],
    [packaged.clientId, packaged.clientSecret],
    [cfg.gmailClientId, cfg.gmailClientSecret],
  ];
  const [clientId, clientSecret] = options.find(([id]) => id) || ["", ""];
  return { clientId, clientSecret: clientSecret || "" };
}

// What is wrong with the values a release build was given; null when they are usable.
// Never includes the values, because this is printed in a public build log.
function clientProblem(clientId, clientSecret) {
  if (!clientId || !clientSecret) return "DARKNODE_GOOGLE_CLIENT_ID and DARKNODE_GOOGLE_CLIENT_SECRET must both be set";
  if (!ID_RE.test(clientId)) return "DARKNODE_GOOGLE_CLIENT_ID is not a client id from the Firebase project (" + PROJECT + ")";
  if (/\s/.test(clientSecret)) return "DARKNODE_GOOGLE_CLIENT_SECRET contains a space or line break";
  return null;
}

module.exports = { FILE, readPackaged, pickClient, clientProblem };
