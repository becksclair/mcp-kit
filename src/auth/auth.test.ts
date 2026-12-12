import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import type { OAuthTokenVerifier } from "@modelcontextprotocol/server";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  CLIENT_EVICTION_MIN_AGE_SECS,
  OAuthGrantsStore,
  StaticKeyStore,
  StaticKeyVerifier,
  composeTokenVerifiers,
  createExternalJwtVerifier,
} from "./index.js";

function tempDb(filename: string): { dir: string; path: string } {
  const dir = mkdtempSync(join(tmpdir(), "mcp-kit-auth-"));

  return { dir, path: join(dir, filename) };
}

function assertStoredDigests(db: DatabaseSync, expected: Record<string, string>) {
  const tables = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all();
  const secrets = Object.values(expected);

  for (const { name } of tables) {
    const rows = db.prepare(`SELECT * FROM "${String(name).replaceAll('"', '""')}"`).all();
    for (const row of rows) {
      for (const value of Object.values(row)) {
        const text = value instanceof Uint8Array ? Buffer.from(value).toString() : String(value);

        assert.ok(!secrets.some((secret) => text.includes(secret)), `Raw secret in ${name}`);
      }
    }
  }

  for (const [query, secret] of Object.entries(expected)) {
    const digest = createHash("sha256").update(secret).digest("hex");

    assert.equal(db.prepare(query).get()?.digest, digest, query);
  }
}

describe("OAuthGrantsStore", () => {
  it("stores SHA-256 digests and revokes the grant chain on refresh replay", () => {
    const { dir, path } = tempDb("oauth.db");
    const resource = "https://example.test/mcp";
    const store = new OAuthGrantsStore({ dbPath: path, resource });
    const db = new DatabaseSync(path, { readOnly: true });

    try {
      const browserCookie = "browser-cookie-token-12345678901234567890";
      const verifier = "v".repeat(48);
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const flowId = store.startFlow(
        {
          clientId: "client-1",
          redirectUri: "http://127.0.0.1:9999/cb",
          codeChallenge: challenge,
          state: "s1",
          scope: "read write",
          resource,
        },
        browserCookie,
      );

      assert.ok(flowId);

      assertStoredDigests(db, {
        "SELECT id_hash AS digest FROM flows": flowId,
        "SELECT browser_hash AS digest FROM flows": browserCookie,
      });

      const approved = store.approveFlow(flowId, browserCookie, "owner", "gen-1");

      assert.ok(approved);

      const issued = store.exchangeCode(approved.code, {
        clientId: "client-1",
        redirectUri: "http://127.0.0.1:9999/cb",
        codeChallenge: challenge,
        resource,
      });

      assert.ok(issued);
      assert.ok(store.verifyAccessToken(issued.access_token));

      assertStoredDigests(db, {
        "SELECT code_hash AS digest FROM grants": approved.code,
        "SELECT digest FROM tokens WHERE kind = 'access'": issued.access_token,
        "SELECT digest FROM tokens WHERE kind = 'refresh'": issued.refresh_token,
      });

      // Refresh rotation accepts Codex's extra `offline_access` scope.
      const rotated = store.refreshGrant(
        issued.refresh_token,
        "client-1",
        "read offline_access",
        resource,
      );

      assert.ok(rotated);
      assert.equal(rotated.scope, "read");
      assert.ok(store.verifyAccessToken(rotated.access_token));

      assertStoredDigests(db, {
        "SELECT digest FROM tokens WHERE kind = 'access' ORDER BY rowid DESC": rotated.access_token,
        "SELECT digest FROM tokens WHERE kind = 'refresh' ORDER BY rowid DESC":
          rotated.refresh_token,
      });

      // Replaying the old refresh token revokes the entire chain, including the newly rotated access token.
      const replay = store.refreshGrant(issued.refresh_token, "client-1", null, resource);

      assert.equal(replay, undefined);
      assert.equal(store.verifyAccessToken(rotated.access_token), undefined);
    } finally {
      db.close();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("evicts oldest unused DCR client once capacity is reached after the grace window", () => {
    const store = new OAuthGrantsStore({
      dbPath: ":memory:",
      resource: "https://example.test/mcp",
    });

    try {
      const t0 = 1_700_000_000;
      const first = store.registerClientIfBelowLimit(
        {
          client_id: "c1",
          client_id_issued_at: t0,
          redirect_uris: ["http://127.0.0.1/cb"],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
        1,
        t0,
      );

      assert.equal(first, true);

      // Within the grace window, c1 cannot be evicted yet.
      const tooSoon = store.registerClientIfBelowLimit(
        {
          client_id: "c2",
          client_id_issued_at: t0 + 60,
          redirect_uris: ["http://127.0.0.1/cb"],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
        1,
        t0 + 60,
      );

      assert.equal(tooSoon, false);

      // After the grace window, c1 is evicted to make room for c2.
      const afterGrace = store.registerClientIfBelowLimit(
        {
          client_id: "c2",
          client_id_issued_at: t0 + CLIENT_EVICTION_MIN_AGE_SECS + 1,
          redirect_uris: ["http://127.0.0.1/cb"],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
        1,
        t0 + CLIENT_EVICTION_MIN_AGE_SECS + 1,
      );

      assert.equal(afterGrace, true);
      assert.equal(store.getClient("c1"), undefined);
      assert.equal(store.getClient("c2")?.client_id, "c2");
    } finally {
      store.close();
    }
  });
});

describe("StaticKeyStore and composeTokenVerifiers", () => {
  it("stores only a SHA-256 digest and display prefix for the issued secret", () => {
    const { dir, path } = tempDb("keys.db");
    const store = new StaticKeyStore(path);
    const db = new DatabaseSync(path, { readOnly: true });

    try {
      const { key } = store.issueKey({ label: "deploy", prefix: "deploy" });

      assertStoredDigests(db, { "SELECT key_hash AS digest FROM static_keys": key });

      assert.equal(store.listKeys()[0]?.prefix, key.slice(0, "deploy_".length + 8));
    } finally {
      db.close();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("never records usage against a replacement that reused the key id", (t) => {
    const { dir, path } = tempDb("keys.db");
    const store = new StaticKeyStore(path);
    const peer = new StaticKeyStore(path);

    try {
      const id = "build";
      const issued = store.issueKey({ id, label: "original", now: 10, ttlSeconds: 2 });

      // Schedule the other connection just before the usage write. Both execute real SQL.
      const prepare = DatabaseSync.prototype.prepare;
      t.mock.method(
        DatabaseSync.prototype,
        "prepare",
        function (this: DatabaseSync, ...args: Parameters<typeof prepare>) {
          if (/\bUPDATE\s+static_keys\b/i.test(args[0])) {
            peer.cleanupExpired(12);
            peer.issueKey({ id, label: "replacement", now: 12 });
          }

          return prepare.apply(this, args);
        },
      );

      const verified = store.verifyKey(issued.key, 11);
      const [replacement] = peer.listKeys();

      assert.equal(replacement?.label, "replacement");
      assert.equal(replacement.lastUsedAt, null);
      assert.equal(verified, undefined);
    } finally {
      peer.close();
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("verifies and revokes static keys and propagates non-InvalidToken errors without falling back", async () => {
    const store = new StaticKeyStore(":memory:");
    const resource = new URL("https://example.test/mcp");
    const verifier = new StaticKeyVerifier(store, resource);

    try {
      const issued = store.issueKey({ label: "ci-script", scopes: ["mail:read"] });
      const auth = await verifier.verifyAccessToken(issued.key);

      assert.equal(auth.clientId, `static-key:${issued.record.id}`);
      assert.deepEqual(auth.scopes, ["mail:read"]);
      assert.equal(store.revokeKey(issued.record.id), true);

      const custom = store.issueKey({
        id: "deploy-bot",
        label: "deploy",
        scopes: ["mail:write"],
        ttlSeconds: 120,
      });

      assert.equal(custom.record.id, "deploy-bot");
      assert.equal(custom.record.expiresAt, custom.record.createdAt + 120);

      assert.throws(() => store.issueKey({ id: "   ", label: "bad" }), RangeError);
      assert.throws(() => store.issueKey({ label: "zero-ttl", ttlSeconds: 0 }), RangeError);
      assert.throws(() => store.issueKey({ label: "neg-ttl", ttlSeconds: -10 }), RangeError);
      assert.throws(() => store.issueKey({ label: "nan-ttl", ttlSeconds: Number.NaN }), RangeError);

      await assert.rejects(() => verifier.verifyAccessToken(issued.key), OAuthError);

      let fallbackCalled = false;
      const fallback: OAuthTokenVerifier = {
        async verifyAccessToken(token) {
          fallbackCalled = true;
          return { token, clientId: "fallback", scopes: [] };
        },
      };

      const failingPrimary: OAuthTokenVerifier = {
        async verifyAccessToken() {
          throw new Error("SQLITE_IOERR");
        },
      };

      const composedError = composeTokenVerifiers(failingPrimary, fallback);

      await assert.rejects(() => composedError.verifyAccessToken("any"), /SQLITE_IOERR/);
      assert.equal(fallbackCalled, false);

      const invalidPrimary: OAuthTokenVerifier = {
        async verifyAccessToken() {
          throw new OAuthError(OAuthErrorCode.InvalidToken, "nope");
        },
      };

      const composedFallback = composeTokenVerifiers(invalidPrimary, fallback);
      const result = await composedFallback.verifyAccessToken("tok");

      assert.equal(fallbackCalled, true);
      assert.equal(result.clientId, "fallback");
    } finally {
      store.close();
    }
  });
});

describe("createExternalJwtVerifier", () => {
  it("verifies audience-bound JWTs and rejects wrong audience or missing scopes", async () => {
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const jwk = await exportJWK(publicKey);
    const issuer = "https://auth.heliasar.test/";
    const audience = "https://mail.heliasar.test/mcp";

    const verifier = createExternalJwtVerifier({
      issuer,
      audience,
      requiredScopes: ["mail:read"],
      getKey: async () => publicKey,
    });

    const validJwt = await new SignJWT({ scope: "mail:read mail:write", azp: "chatgpt" })
      .setProtectedHeader({ alg: "ES256", kid: jwk.kid ?? "k1" })
      .setIssuer(issuer)
      .setAudience(audience)
      .setSubject("bex")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    const auth = await verifier.verifyAccessToken(validJwt);

    assert.equal(auth.clientId, "chatgpt");
    assert.deepEqual(auth.scopes, ["mail:read", "mail:write"]);
    assert.equal(auth.extra?.subject, "bex");

    const wrongAudienceJwt = await new SignJWT({ scope: "mail:read" })
      .setProtectedHeader({ alg: "ES256" })
      .setIssuer(issuer)
      .setAudience("https://other.heliasar.test/mcp")
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(() => verifier.verifyAccessToken(wrongAudienceJwt), OAuthError);

    const missingScopeJwt = await new SignJWT({ scope: "other" })
      .setProtectedHeader({ alg: "ES256" })
      .setIssuer(issuer)
      .setAudience(audience)
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(
      () => verifier.verifyAccessToken(missingScopeJwt),
      (err: unknown) => err instanceof OAuthError && err.code === OAuthErrorCode.InsufficientScope,
    );
  });
});
