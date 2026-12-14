# Verificahub ID integrator sample

Run the [Node.js app](#nodejs) for a complete sign-in, from the button to a verified phone number.
The [Python](#python), [PHP](#php) and [C#](#c) examples generate an encrypted authorization URL for use in your own backend.

## Setup

1. Create a Verificahub ID client in the dashboard and register the exact callback URL, for example
   `http://localhost:3000/callback`. For testing on another device, use an HTTPS tunnel and register its URL with the same path.
2. Run `cp .env.example .env` in a fresh checkout. Set `CLIENT_ID`, `CLIENT_SECRET` and `BASE_URL` in the file.
   Set `BASE_URL` to the app origin, for example `http://localhost:3000`. The examples append `/callback`.
3. For a known number, set `EXPECTED_PHONE` to a test number you control in the format `+79991234567`.
   Leave it empty to let the user enter their number. Keep the secret and full authorization links out of logs.

Run the commands below from the repository root. Node.js reads `.env` automatically.
For the command-line examples, set the variables in your shell or load your own trusted, shell-compatible `.env` once.

```bash
set -a
. ./.env
set +a
```

## Node.js

Use Node.js 22 or later. Set `ENCRYPTED_REQUEST=1` in `.env` for encrypted sign-in.
By default the app starts an ordinary GET sign-in and ignores `EXPECTED_PHONE`.

```bash
npm ci
npm start
```

Run `npm test` to check signing and encryption with temporary keys and no client credentials.

Open your configured `BASE_URL` and click **Verify with phone**. The app creates a fresh request
on click. Complete verification in the same browser. The [callback](./server.js) checks the
browser cookie and one-time state, exchanges the code and verifies the signed assertion using the
issuer, client ID, nonce, verified flag and expected phone.

The demo keeps attempts in memory for 15 minutes and supports one active attempt per browser.
For a multi-instance app, use shared server-side sessions. The optional `/webhook` route is a
placeholder and never establishes verification.

## Python

Use Python 3.12 or later. [authorize.py](./examples/python/authorize.py) uses `jwcrypto` and `cryptography`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r examples/python/requirements.txt
.venv/bin/python examples/python/authorize.py
```

## PHP

Use PHP 8.2 or later with OpenSSL, HTTPS streams and Composer 2.
[authorize.php](./examples/php/authorize.php) uses phpseclib for RSA-OAEP with SHA-256 and MGF1-SHA256.

```bash
composer install --working-dir=examples/php
php examples/php/authorize.php
```

## C#

Use the .NET 10 SDK. [Program.cs](./examples/csharp/Program.cs) uses jose-jwt and the .NET cryptography APIs.

```bash
dotnet run --project examples/csharp
```

## How to use an encrypted link

The command-line examples print a URL and stop. They always use encryption. To integrate one,
save the generated state, nonce and expected phone in the user's server-side session **before**
redirecting to the URL. The standalone generators have no callback handler. A link they produce
does not belong to the Node app's session.

- Fetch the [public JWKS](https://id-api.verificahub.ru/.well-known/jwks.json) and select the RSA
  key with `use=enc` and `alg=RSA-OAEP-256`. Use the returned `kid`. The [Node helper](./encrypted-request.js)
  caches this key for five minutes.
- Derive 32 bytes with HKDF-SHA256 using the UTF-8 client secret as input, client ID as salt and
  `verificahub-id/authorize/v1` as info. Sign the claims with HS256, then encrypt the signed JWT
  with RSA-OAEP-256 and A256GCM. Only the backend needs the client secret.
- Open the link once within 120 seconds. Generate a fresh `jti`, state and nonce for each new attempt.
- At the registered callback verify state, exchange the code server-side, then verify the RS256
  assertion against the signing key (`use=sig`). Check the verified phone against your saved number.

See [encrypted requests](https://docs.verificahub.ru/en/docs/id/encrypted-request/) and
[code exchange](https://docs.verificahub.ru/en/docs/id/integration/) for the wire formats.

## JavaScript widget

With the Verificahub ID widget checked out next to this project, set
`WIDGET_DIR=../verificahub-id-widget` in `.env`. Restart the sample and visit
`/example.html` on the exact origin configured in `BASE_URL`. Use the registered
`/callback` on that same origin. The widget example always starts encrypted requests.

Try a custom sign-in button, then submit a number. The popup signals completion only after
the backend checks the assertion. The sample accepts a matching form submission once within
two minutes. Its in-memory proof store is for a single process. No lead or account is created.
For a real site, bind the result to the current user and action, use durable server sessions,
and apply your normal CSRF and abuse controls.

For an opt-in embedded test use HTTPS, register the exact site origin for embedding and set the SDK mode to `modal` or `inline` with a separate inline container. The sample uses the same encrypted request and code exchange. Its callback signals the original page only after verification. Browser-only results cannot authorize `/leads`.
