# VERIFICAHUB ID — integrator sample

A tiny Node/Express app showing how a site adds **"Verify with phone"** using the VerificaHub id-api
(Module B). One process serves both the web page and the server-side callback/exchange.

```
GET  /            → "Verify with phone" button → id-api /authorize?client_id&redirect_uri&state
                    (id-api hosts the phone + OTP page, then 302s back)
GET  /callback    → receives ?code&state → POST id-api /exchange (client_id + secret) → verified phone
                    → verifies the signed assertion against id-api's JWKS
POST /webhook     → optional reliability signal (see below)
```

## Run it

1. **Create a client** in the Verificaub dashboard (Clients → create). Copy the `client_id` + `client_secret`.
2. **Expose your localhost** so the redirect comes back to you and you get a stable https origin:
   ```bash
   ngrok http 3000            # copy the https URL, e.g. https://abc123.ngrok-free.app
   ```
3. **Register the redirect_uri** on the client: add `https://<ngrok>/callback` to its **Redirect URIs**
   (exact match — id-api rejects anything not on the allowlist).
4. **Configure + run** (one process — it serves both the web page *and* the API/callback; there is no
   separate "api" and "ui" to start):
   ```bash
   cp .env.example .env        # set CLIENT_ID, CLIENT_SECRET, BASE_URL=<your ngrok https URL>
   npm install
   npm run dev                 # auto-reload on save; or `npm start` for a plain run
   ```
   Both scripts load `.env` automatically (`node --env-file`). Requires Node ≥ 20.6 (Node 22 recommended).
5. Open the ngrok URL, click **Verify with phone**, complete the code on the hosted page — you land back on
   `/callback` with the verified number.

> Why ngrok, not `localhost`? id-api does allow an `http://localhost:PORT/callback` redirect (loopback), so
> the browser round-trip works locally. But ngrok gives a stable **https** origin that also works for the
> optional webhook (id-api → your server, which can't reach `localhost`) and for testing from a phone.

## What about the webhook?

**You're right that it's not the main path.** The result is delivered by the **redirect → code → exchange**
above; that's complete on its own. The webhook is an *optional reliability signal*: id-api can POST the
outcome (masked phone only) to your `/webhook` so you still learn a verification **succeeded even if the
browser redirect was lost** (user closed the tab / dropped network after verifying but before the 302). It
also fits future async methods. For a plain verify-only flow you can ignore it. **Note:** id-api doesn't fire
webhooks yet — the field just stores the URL on the client; `/webhook` here is a placeholder for when it does.
