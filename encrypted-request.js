import { hkdfSync, randomUUID } from "node:crypto";
import { CompactEncrypt, SignJWT, importJWK } from "jose";

let cached;

async function encryptionKey(issuer) {
  if (cached?.issuer === issuer && cached.until > Date.now()) return cached;
  const response = await fetch(new URL("/.well-known/jwks.json", issuer), { redirect: "error", signal: AbortSignal.timeout(5000) });
  if (!response.ok) throw new Error("Cannot fetch Verificahub ID keys");
  const { keys } = await response.json();
  const jwk = keys.find(k => k.use === "enc" && k.kty === "RSA" && k.alg === "RSA-OAEP-256" && k.kid);
  if (!jwk) throw new Error("Encrypted authorization is unavailable");
  const key = await importJWK(jwk);
  cached = { issuer, kid: jwk.kid, key, until: Date.now() + 300_000 };
  return cached;
}

// Server only. The client secret never enters the request object.
export async function encryptedRequest({ issuer, client_id, client_secret, redirect_uri, phone, state, nonce }) {
  const { kid, key } = await encryptionKey(issuer);
  const macKey = new Uint8Array(hkdfSync("sha256", client_secret, client_id, "verificahub-id/authorize/v1", 32));
  const now = Math.floor(Date.now() / 1000);
  const signed = await new SignJWT({ client_id, redirect_uri, phone, state, nonce })
    .setProtectedHeader({ alg: "HS256", typ: "oauth-authz-req+jwt" })
    .setIssuer(client_id)
    .setAudience(issuer)
    .setIssuedAt(now)
    .setExpirationTime(now + 120)
    .setJti(randomUUID())
    .sign(macKey);
  return new CompactEncrypt(new TextEncoder().encode(signed))
    .setProtectedHeader({ alg: "RSA-OAEP-256", enc: "A256GCM", cty: "JWT", kid })
    .encrypt(key);
}
