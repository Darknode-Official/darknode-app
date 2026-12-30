#!/usr/bin/env node
// Writes lib/webshell/google-client.json for a release build, from the
// DARKNODE_GOOGLE_CLIENT_ID and DARKNODE_GOOGLE_CLIENT_SECRET environment variables.
// Stops the build when they are missing or wrong: every release up to 2.56.2 shipped
// without a client, so "Continue with Google" failed for everyone.
import { writeFileSync } from "node:fs";
import client from "../lib/webshell/google-client.js";

const clientId = process.env.DARKNODE_GOOGLE_CLIENT_ID || "";
const clientSecret = process.env.DARKNODE_GOOGLE_CLIENT_SECRET || "";
const problem = client.clientProblem(clientId, clientSecret);
if (problem) { console.error("Google sign-in client: " + problem + "."); process.exit(1); }
writeFileSync(process.argv[2] || client.FILE, JSON.stringify({ clientId, clientSecret }) + "\n");
console.log("Google sign-in client written.");
