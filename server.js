// Verificahub ID sign-in, callback and server-side assertion verification.
import { encryptedRequest } from "./encrypted-request.js";
import express from "express";
import crypto from "crypto";
import { resolve } from "node:path";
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
if ((ENCRYPTED_REQUEST === "1" || process.env.WIDGET_DIR) && EXPECTED_PHONE && !/^\+7[0-9]{10}$/.test(EXPECTED_PHONE)) {
  throw new Error("Invalid EXPECTED_PHONE");
}
const REDIRECT_URI = `${BASE_URL.replace(/\/$/, "")}/callback`;
const JWKS = createRemoteJWKSet(new URL(`${issuer}/.well-known/jwks.json`));
const pendingStates = new Map(); // state -> expected nonce and number for this demo attempt

const cookie = { httpOnly: true, secure: BASE_URL.startsWith("https:"), sameSite: "lax", path: "/callback" };
const proofCookie = { ...cookie, path: "/leads" };
const proofs = new Map();
const lifetime = 15 * 60_000;
setInterval(() => {
  for (const [key, proof] of proofs) {
    if (proof.expires <= Date.now()) proofs.delete(key);
  }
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

// Opt in to the widget example without exposing a directory or requiring a second checkout.
if (process.env.WIDGET_DIR) {
  for (const asset of ["widget.js", "logo.svg", "example.html"]) {
    app.get("/" + asset, (_req, res) => res.set("Referrer-Policy", "same-origin").sendFile(resolve(process.env.WIDGET_DIR, asset)));
  }
  app.post("/auth/start", (req, res) => {
    if (req.get("origin") !== new URL(BASE_URL).origin || !req.is("application/json")) return res.sendStatus(403);
    const { phone, mode } = req.body;
    if (!["popup", "redirect", "modal", "inline"].includes(mode) ||
        (phone !== undefined && (typeof phone !== "string" || !/^\+7[0-9]{10}$/.test(phone)))) {
      return res.sendStatus(400);
    }
    if (EXPECTED_PHONE && phone && phone !== EXPECTED_PHONE) return res.sendStatus(400);
    return start(res, { mode, phone: EXPECTED_PHONE || phone });
  });
  app.post("/leads", express.urlencoded({ extended: false }), (req, res) => {
    if (req.get("origin") !== new URL(BASE_URL).origin) return res.sendStatus(403);
    const key = req.headers.cookie?.match(/(?:^|; *)vh_proof=([a-f0-9]{64})(?:;|$)/)?.[1];
    const proof = proofs.get(key);
    proofs.delete(key);
    res.clearCookie("vh_proof", proofCookie);
    const phone = typeof req.body?.phone === "string" && req.body.phone.replace(/[ ()-]/g, "");
    if (!proof || proof.expires <= Date.now() || phone !== proof.phone) return res.sendStatus(403);
    res.send(page("Phone verified", "<p>Demo submission accepted. No lead was saved.</p>"));
  });
}

app.post("/start", (_req, res) => start(res));

async function start(res, widget) {
  const state = crypto.randomBytes(16).toString("hex");
  const nonce = crypto.randomBytes(16).toString("hex");
  const authorize = new URL("/authorize", hosted);
  authorize.searchParams.set("client_id", CLIENT_ID);
  const phone = widget ? widget.phone : ENCRYPTED_REQUEST === "1" ? EXPECTED_PHONE || undefined : undefined;
  if (widget || ENCRYPTED_REQUEST === "1") {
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
  pendingStates.set(state, { browser, nonce, phone, popup: !!widget && widget.mode !== "redirect", expires: Date.now() + lifetime });
  res.cookie("vh_attempt", browser, { ...cookie, maxAge: lifetime });
  if (widget) return res.json({ url: authorize.href });
  res.redirect(303, authorize.toString());
}

function popupResult(res, type) {
  res.send(page("Verificahub ID", `<p>Return to the original tab.</p>
    <script>
      const framed = window.parent !== window;
      (framed ? window.parent : window.opener)?.postMessage({type: "vh-id:${type}"}, location.origin);
      if (!framed) window.close();
    </script>`));
}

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
    if (expected.popup) return popupResult(res, "cancel");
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
  if (expected.popup) {
    if (expected.phone) {
      const key = crypto.randomBytes(32).toString("hex");
      proofs.set(key, { phone: claims.phone_number, expires: Date.now() + 120_000 });
      res.cookie("vh_proof", key, { ...proofCookie, maxAge: 120_000 });
    }
    return popupResult(res, "complete");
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
