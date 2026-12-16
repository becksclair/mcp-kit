import assert from "node:assert/strict";
import { test } from "node:test";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { createSigningKey, startJwksServer } from "@heliasar/mcp-kit/dev-jwks";

test("dev-jwks runs directly in Node, serves Ed25519 JWKS at /keys, and signs verifiable JWTs", async (t) => {
  const jwks = await startJwksServer({
    issuer: "https://auth.example.test",
    subject: "owner",
    ttlSeconds: 300,
  });

  t.after(() => jwks.close());

  assert.match(jwks.url, /^http:\/\/127\.0\.0\.1:[1-9]\d*\/keys$/);

  const res = await fetch(jwks.url);

  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");

  const body = await res.json();

  assert.equal(body.keys.length, 1);
  assert.equal(body.keys[0].kty, "OKP");
  assert.equal(body.keys[0].crv, "Ed25519");
  assert.equal(body.keys[0].alg, "EdDSA");
  assert.equal(body.keys[0].use, "sig");
  assert.equal(body.keys[0].kid, jwks.kid);
  assert.equal("d" in body.keys[0], false);

  const audience = "http://127.0.0.1:9999/mcp";
  const token = jwks.sign(audience, ["items.read", "items.write"]);

  assert.deepEqual(decodeProtectedHeader(token), {
    alg: "EdDSA",
    kid: jwks.kid,
    typ: "JWT",
  });

  const { payload } = await jwtVerify(token, createLocalJWKSet(body), {
    issuer: "https://auth.example.test",
    audience,
    algorithms: ["EdDSA"],
  });

  assert.equal(payload.sub, "owner");
  assert.equal(payload.scope, "items.read items.write");
  assert.equal(payload.exp - payload.iat, 300);

  // Supports space-separated scope strings and claim overrides for negative tests.
  const overridden = jwks.sign(audience, "items.read", {
    sub: "guest",
    exp: 10,
    client_id: "other",
  });
  const decoded = JSON.parse(Buffer.from(overridden.split(".")[1], "base64url").toString("utf8"));

  assert.equal(decoded.scope, "items.read");
  assert.equal(decoded.sub, "guest");
  assert.equal(decoded.exp, 10);
  assert.equal(decoded.client_id, "other");
  assert.notEqual(decoded.jti, payload.jti);

  const notFound = await fetch(new URL("/other", jwks.url));

  assert.equal(notFound.status, 404);

  const wrongMethod = await fetch(jwks.url, { method: "POST" });

  assert.equal(wrongMethod.status, 405);

  // close() is idempotent.
  await jwks.close();
  await jwks.close();
});

test("dev-jwks validates options", async () => {
  assert.throws(() => createSigningKey({ issuer: "", subject: "s" }), /issuer/);
  assert.throws(() => createSigningKey({ issuer: "i", subject: "" }), /subject/);
  assert.throws(() => createSigningKey({ issuer: "i", subject: "s", ttlSeconds: 0 }), /ttlSeconds/);
  await assert.rejects(() => startJwksServer({ issuer: "i", subject: "s", port: -1 }), /port/);
});
