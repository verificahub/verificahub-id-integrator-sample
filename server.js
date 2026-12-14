// Verificahub ID sign-in, callback and server-side assertion verification.
import { encryptedRequest } from "./encrypted-request.js";
import express from "express";
import crypto from "crypto";
import { createRemoteJWKSet, jwtVerify } from "jose";

const {
  ID_API_URL = "https://id-api.verificahub.ru",
  ID_WEB_URL,
  CLIENT_ID,
  CLIENT_SECRET,
  ENCRYPTED_REQUEST,
  EXPECTED_PHONE,
  BASE_URL,                       // your public URL (e.g. the ngrok https URL) — the redirect_uri host
  PORT = 3000,
} = process.env;

if (!CLIENT_ID || !CLIENT_SECRET || !BASE_URL) {
  console.error("Set CLIENT_ID, CLIENT_SECRET and BASE_URL (see .env.example / README).");
  process.exit(1);
}

const issuer = ID_API_URL.replace(/\/$/, "");
const hosted = ID_WEB_URL || (issuer === "https://id-api.verificahub.ru" ? "https://id.verificahub.ru" : issuer);
if (ENCRYPTED_REQUEST === "1" && EXPECTED_PHONE && !/^\+7[0-9]{10}$/.test(EXPECTED_PHONE)) {
  throw new Error("Invalid EXPECTED_PHONE");
}
const REDIRECT_URI = `${BASE_URL.replace(/\/$/, "")}/callback`;
const JWKS = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`));
const pendingStates = new Map(); // state -> expected nonce and number for this demo attempt

const cookie = { httpOnly: true, secure: BASE_URL.startsWith("https:"), sameSite: "lax", path: "/callback" };
const lifetime = 15 * 60_000;
setInterval(() => {
  for (const [id, attempt] of pendingStates) {
    if (attempt.expires <= Date.now()) pendingStates.delete(id);
  }
}, 60_000).unref();

const app = express();
app.use((_req, res, next) => {
  res.set({ "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
  next();
});
app.use(express.json());

const page = (title, body) => `<!doctype html><meta charset="utf-8">
<title>${title}</title><meta name="viewport" content="width=device-width,initial-scale=1">
<body style="font-family:system-ui;max-width:520px;margin:12vh auto;padding:24px;line-height:1.5">
<h1 style="font-size:20px">${title}</h1>${body}</body>`;

// Mint a fresh request on click so the two-minute lifetime starts when the user is ready.
app.get("/", (_req, res) => {
  res.send(page("Sample integrator", `
    <p>Verify your phone with Verificahub ID.</p>
    <form method="post" action="/start">
      <button style="padding:12px 18px;background:#1E6FFF;color:#fff;border:0;border-radius:8px">Verify with phone</button>
    </form>`));
});

app.post("/start", async (_req, res) => {
  const state = crypto.randomBytes(16).toString("hex");
  const nonce = crypto.randomBytes(16).toString("hex");
  const authorize = new URL("/authorize", hosted);
  authorize.searchParams.set("client_id", CLIENT_ID);
  const phone = ENCRYPTED_REQUEST === "1" ? EXPECTED_PHONE || undefined : undefined;
  if (ENCRYPTED_REQUEST === "1") {
    try {
      const request = await encryptedRequest({
        issuer, client_id: CLIENT_ID, client_secret: CLIENT_SECRET,
        redirect_uri: REDIRECT_URI, state, nonce, phone,
      });
      authorize.searchParams.set("request", request);
    } catch {
      return res.status(502).send(page("Encrypted sign-in unavailable", "<p>Check the server's encryption key.</p>"));
    }
  } else {
    authorize.searchParams.set("redirect_uri", REDIRECT_URI);
    authorize.searchParams.set("state", state);
    authorize.searchParams.set("nonce", nonce);
  }
  const browser = crypto.randomBytes(32).toString("hex");
  pendingStates.set(state, { browser, nonce, phone, expires: Date.now() + lifetime });
  res.cookie("vh_attempt", browser, { ...cookie, maxAge: lifetime });
  res.redirect(303, authorize.toString());
});

// Match the callback to the browser and consume the attempt before the exchange.
app.get("/callback", async (req, res) => {
  const { code, state, error } = req.query;
  const expected = pendingStates.get(state);
  const browser = req.headers.cookie?.match(/(?:^|; *)vh_attempt=([a-f0-9]{64})(?:;|$)/)?.[1];
  if (!expected || expected.browser !== browser || expected.expires <= Date.now()) {
    return res.status(400).send(page("Bad state", '<p><a href="/">Start a new verification</a></p>'));
  }
  pendingStates.delete(state);
  res.clearCookie("vh_attempt", cookie);
  if (error || typeof code !== "string" || !code) {
    return res.status(400).send(page("Verification cancelled", '<p><a href="/">Try again</a></p>'));
  }

  let claims;
  try {
    const response = await fetch(`${issuer}/exchange`, {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(10000),
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, code }),
    });
    if (!response.ok) throw new Error("Exchange failed");
    const { assertion } = await response.json();
    ({ payload: claims } = await jwtVerify(assertion, JWKS, {
      issuer, audience: CLIENT_ID, algorithms: ["RS256"], requiredClaims: ["exp", "iat"],
    }));
  } catch {
    return res.status(502).send(page("Could not verify the response", '<p><a href="/">Try again</a></p>'));
  }

  if (claims.nonce !== expected.nonce || claims.phone_number_verified !== true ||
      typeof claims.phone_number !== "string" || !/^\+7[0-9]{10}$/.test(claims.phone_number) ||
      (expected.phone && claims.phone_number !== expected.phone)) {
    return res.status(400).send(page("Verification failed", "<p>The assertion does not match this attempt.</p>"));
  }
  res.send(page("Verified ✓", `<p><b>${claims.phone_number}</b></p><p><a href="/">Start over</a></p>`));
});

// Optional reliability signal — id-api can POST here when a verification completes (masked phone only),
// so you learn the outcome even if the browser redirect above was lost. Not fired by id-api yet.
app.post("/webhook", (req, res) => {
  // Do not log the body or accept an unauthenticated webhook as proof.
  res.sendStatus(204);
});

app.listen(PORT, () => {
  console.log(`Sample integrator on http://localhost:${PORT}`);
  console.log(`  id-api:       ${ID_API_URL}`);
  console.log(`  redirect_uri: ${REDIRECT_URI}   (register this in the client's allowlist)`);
});
