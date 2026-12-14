import assert from "node:assert/strict";
import { generateKeyPairSync, hkdfSync } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import test from "node:test";
import { compactDecrypt, jwtVerify } from "jose";
import { encryptedRequest } from "./encrypted-request.js";

test("signs each attempt separately and encrypts with the advertised encryption key", async t => {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const enc = { ...publicKey.export({ format: "jwk" }), kid: "active", use: "enc", alg: "RSA-OAEP-256" };
  let reads = 0;
  const server = createServer((req, res) => {
    reads++;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ keys: [{ kid: "signing", use: "sig", alg: "RS256" }, enc] }));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const issuer = `http://127.0.0.1:${server.address().port}`;
  const client_id = "sample";
  const client_secret = "test-only";
  const key = new Uint8Array(hkdfSync("sha256", client_secret, client_id, "verificahub-id/authorize/v1", 32));
  const ids = new Set();
  for (const phone of [undefined, "+79991234567"]) {
    const request = await encryptedRequest({
      issuer, client_id, client_secret, phone, redirect_uri: "http://localhost:3000/callback",
      state: "state", nonce: "nonce",
    });
    const { protectedHeader, plaintext } = await compactDecrypt(request, privateKey);
    assert.deepEqual(protectedHeader, { alg: "RSA-OAEP-256", enc: "A256GCM", cty: "JWT", kid: "active" });
    const signed = await jwtVerify(plaintext, key, { algorithms: ["HS256"], issuer: client_id, audience: issuer });
    assert.equal(signed.protectedHeader.typ, "oauth-authz-req+jwt");
    const claims = signed.payload;
    assert.equal(claims.client_id, client_id);
    assert.equal(claims.phone, phone);
    assert.equal(claims.state, "state");
    assert.equal(claims.nonce, "nonce");
    assert.equal(claims.exp - claims.iat, 120);
    assert.ok(claims.jti && !ids.has(claims.jti));
    ids.add(claims.jti);
    assert.ok(!JSON.stringify(claims).includes(client_secret));
  }
  assert.equal(reads, 1);
});
