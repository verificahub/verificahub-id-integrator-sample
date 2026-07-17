// Sample integrator for VerificaHub id-api (Module B). Demonstrates the whole flow:
//   1. browser → GET /              → "Verify with phone" → redirects to id-api /authorize
//   2. id-api  → hosted verify page → user enters phone + code
//   3. id-api  → 302 back to /callback?code&state
//   4. server  → POST id-api /exchange (client_id + client_secret) → { phoneNumber, assertion }
//   5. server  → verifies the assertion signature against id-api's JWKS, shows the phone
//
// The redirect_uri + exchange is the whole result path. The optional /webhook below is a *reliability*
// signal (see README) — id-api doesn't fire it yet.

import express from "express";
import crypto from "crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

const {
  ID_API_URL = "https://id-api.verificahub.ru",
  CLIENT_ID,
  CLIENT_SECRET,
  BASE_URL,                       // your public URL (e.g. the ngrok https URL) — the redirect_uri host
  PORT = 3000,
} = process.env;

if (!CLIENT_ID || !CLIENT_SECRET || !BASE_URL) {
  console.error("Set CLIENT_ID, CLIENT_SECRET and BASE_URL (see .env.example / README).");
  process.exit(1);
}

const REDIRECT_URI = `${BASE_URL.replace(/\/$/, "")}/callback`;
const JWKS = createRemoteJWKSet(new URL(`${ID_API_URL}/.well-known/jwks.json`));
const pendingStates = new Map(); // state -> createdAt (CSRF guard; in-memory for the demo)

const app = express();
app.use(express.json());

const page = (title, body) => `<!doctype html><meta charset="utf-8">
<title>${title}</title><meta name="viewport" content="width=device-width,initial-scale=1">
<body style="font-family:system-ui;max-width:520px;margin:12vh auto;padding:24px;line-height:1.5">
<h1 style="font-size:20px">${title}</h1>${body}</body>`;

// 1. Start: link the user to id-api /authorize with our client_id + redirect_uri + state.
app.get("/", (_req, res) => {
  const state = crypto.randomBytes(16).toString("hex");
  pendingStates.set(state, Date.now());
  const authorize = new URL(`${ID_API_URL}/authorize`);
  authorize.searchParams.set("client_id", CLIENT_ID);
  authorize.searchParams.set("redirect_uri", REDIRECT_URI);
  authorize.searchParams.set("state", state);
  authorize.searchParams.set("nonce", crypto.randomBytes(8).toString("hex"));
  res.send(page("Sample integrator", `
    <p>Sign in / sign up demo — verify your phone via VerificaHub.</p>
    <p><a href="${authorize}" style="display:inline-block;padding:12px 18px;background:#1E6FFF;color:#fff;border-radius:8px;text-decoration:none">Verify with phone</a></p>
    <p style="color:#888;font-size:13px">redirect_uri: <code>${REDIRECT_URI}</code> — this exact value must be in the client's allowlist.</p>`));
});

// 3+4+5. id-api redirects here with ?code&state. Exchange the code server-to-server, then verify.
app.get("/callback", async (req, res) => {
  const { code, state, error, message } = req.query;
  if (error) return res.status(400).send(page("Verification cancelled", `<p><b>${error}</b>: ${message ?? ""}</p><p><a href="/">Try again</a></p>`));
  if (!state || !pendingStates.has(state)) return res.status(400).send(page("Bad state", "<p>Unknown or reused <code>state</code> (CSRF guard).</p>"));
  pendingStates.delete(state);
  if (!code) return res.status(400).send(page("No code", "<p>Missing <code>code</code>.</p>"));

  // Server-to-server: redeem the one-time code with our client credentials.
  const r = await fetch(`${ID_API_URL}/exchange`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, code }),
  });
  if (!r.ok) return res.status(502).send(page("Exchange failed", `<pre>${r.status} ${await r.text()}</pre>`));
  const result = await r.json(); // { assertion, phoneNumber, phoneNumberVerified, acr, method }

  // Best practice: verify the signed assertion against id-api's JWKS (don't just trust the JSON).
  let claims;
  try {
    ({ payload: claims } = await jwtVerify(result.assertion, JWKS, { issuer: ID_API_URL, audience: CLIENT_ID }));
  } catch (e) {
    return res.status(502).send(page("Assertion failed to verify", `<pre>${e}</pre>`));
  }

  res.send(page("Verified ✓", `
    <p style="font-size:22px"><b>${result.phoneNumber}</b></p>
    <p>method: <code>${result.method}</code> · assurance: <code>${result.acr}</code> · verified: ${result.phoneNumberVerified}</p>
    <p style="color:#888;font-size:13px">Signature verified against ${ID_API_URL}/.well-known/jwks.json (iss=${claims.iss}, aud=${claims.aud}).</p>
    <p><a href="/">Start over</a></p>`));
});

// Optional reliability signal — id-api can POST here when a verification completes (masked phone only),
// so you learn the outcome even if the browser redirect above was lost. Not fired by id-api yet.
app.post("/webhook", (req, res) => {
  console.log("[webhook] event:", JSON.stringify(req.body));
  res.sendStatus(204);
});

app.listen(PORT, () => {
  console.log(`Sample integrator on http://localhost:${PORT}`);
  console.log(`  id-api:       ${ID_API_URL}`);
  console.log(`  redirect_uri: ${REDIRECT_URI}   (register this in the client's allowlist)`);
});
