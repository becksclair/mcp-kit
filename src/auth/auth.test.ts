import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import type { OAuthTokenVerifier } from "@modelcontextprotocol/server";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  AuthUnavailableError,
  CLIENT_EVICTION_MIN_AGE_SECS,
  OAuthGrantsStore,
  StaticKeyStore,
  StaticKeyVerifier,
  composeTokenVerifiers,
  createExternalJwtVerifier,
  resolveDevJwtAuth,
  withExpectedSubject,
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

  it("enforces expectedSubject without leaking subject values", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA");
    const jwk = await exportJWK(publicKey);
    const issuer = "https://auth.heliasar.test/";
    const audience = "https://mail.heliasar.test/mcp";
    const verifier = createExternalJwtVerifier({
      issuer,
      audience,
      expectedSubject: "expected-user",
      getKey: async () => publicKey,
    });
    const sign = (subject?: string) => {
      const jwt = new SignJWT({ scope: "mail:read" })
        .setProtectedHeader({ alg: "EdDSA", kid: jwk.kid ?? "k1" })
        .setIssuer(issuer)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime("5m");
      if (subject !== undefined) jwt.setSubject(subject);

      return jwt.sign(privateKey);
    };

    const accepted = await verifier.verifyAccessToken(await sign("expected-user"));

    assert.equal(accepted.extra?.subject, "expected-user");

    for (const token of [await sign("actual-secret-subject"), await sign()]) {
      await assert.rejects(
        () => verifier.verifyAccessToken(token),
        (err: unknown) =>
          err instanceof OAuthError &&
          err.code === OAuthErrorCode.InvalidToken &&
          !err.message.includes("expected-user") &&
          !err.message.includes("actual-secret-subject"),
      );
    }
  });

  it("enforces requireKid by default only for remote JWKS verifiers", async () => {
    const { publicKey, privateKey } = await generateKeyPair("EdDSA");
    const jwk = await exportJWK(publicKey);
    const issuer = "https://auth.heliasar.test/";
    const audience = "https://mail.heliasar.test/mcp";
    const sign = (kid?: string) => {
      const jwt = new SignJWT({ scope: "mail:read" })
        .setIssuer(issuer)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime("5m");
      jwt.setProtectedHeader({ alg: "EdDSA", ...(kid !== undefined ? { kid } : {}) });

      return jwt.sign(privateKey);
    };

    const localKeyVerifier = createExternalJwtVerifier({
      issuer,
      audience,
      getKey: async () => publicKey,
    });
    const explicitlyRequired = createExternalJwtVerifier({
      issuer,
      audience,
      getKey: async () => publicKey,
      requireKid: true,
    });

    assert.equal(
      (await localKeyVerifier.verifyAccessToken(await sign())).extra?.subject,
      undefined,
    );
    await assert.rejects(
      async () => explicitlyRequired.verifyAccessToken(await sign()),
      (err: unknown) => err instanceof OAuthError && err.code === OAuthErrorCode.InvalidToken,
    );
    await assert.rejects(
      async () => explicitlyRequired.verifyAccessToken(await sign("")),
      (err: unknown) => err instanceof OAuthError && err.code === OAuthErrorCode.InvalidToken,
    );
    assert.ok(await explicitlyRequired.verifyAccessToken(await sign("k1")));

    let jwksFetches = 0;
    const server = createServer((_req, res) => {
      jwksFetches += 1;
      res.setHeader("Content-Type", "application/json");
      res.end(
        JSON.stringify({
          keys: [
            { ...jwk, kid: "k1", alg: "EdDSA", use: "sig" },
            { ...jwk, kid: "k2", alg: "EdDSA", use: "sig" },
          ],
        }),
      );
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();

    assert.ok(address && typeof address !== "string");

    const remoteVerifier = createExternalJwtVerifier({
      issuer,
      audience,
      jwksUri: `http://127.0.0.1:${address.port}/keys`,
    });

    try {
      await assert.rejects(
        async () => remoteVerifier.verifyAccessToken(await sign()),
        (err: unknown) => err instanceof OAuthError && err.code === OAuthErrorCode.InvalidToken,
      );
      assert.equal(jwksFetches, 0);

      const unsupportedCrit = await new SignJWT({ scope: "mail:read" })
        .setProtectedHeader({ alg: "EdDSA", kid: "k1", crit: ["unknown_ext"], unknown_ext: true })
        .setIssuer(issuer)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey, { crit: { unknown_ext: false } });

      await assert.rejects(
        () => remoteVerifier.verifyAccessToken(unsupportedCrit),
        (err: unknown) => err instanceof OAuthError && err.code === OAuthErrorCode.InvalidToken,
      );
      assert.ok(await remoteVerifier.verifyAccessToken(await sign("k1")));
      assert.equal(jwksFetches, 1);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("raises AuthUnavailableError for non-JOSE failures and propagates it through composition", async () => {
    const { privateKey } = await generateKeyPair("EdDSA");
    const issuer = "https://auth.heliasar.test/";
    const audience = "https://mail.heliasar.test/mcp";
    const outage = new TypeError("fetch failed");
    const verifier = createExternalJwtVerifier({
      issuer,
      audience,
      getKey: async () => {
        throw outage;
      },
    });
    const token = await new SignJWT({ scope: "mail:read" })
      .setProtectedHeader({ alg: "EdDSA", kid: "k1" })
      .setIssuer(issuer)
      .setAudience(audience)
      .setIssuedAt()
      .setExpirationTime("5m")
      .sign(privateKey);

    await assert.rejects(
      () => verifier.verifyAccessToken(token),
      (err: unknown) =>
        err instanceof AuthUnavailableError &&
        err.name === "AuthUnavailableError" &&
        err.message === "Authentication service unavailable" &&
        err.cause === outage,
    );

    const oauthFailure = new OAuthError(OAuthErrorCode.TemporarilyUnavailable, "jwks unavailable");
    const oauthThrower = createExternalJwtVerifier({
      issuer,
      audience,
      getKey: async () => {
        throw oauthFailure;
      },
    });

    await assert.rejects(
      () => oauthThrower.verifyAccessToken(token),
      (err: unknown) => {
        return err === oauthFailure;
      },
    );

    let fallbackCalled = false;
    const fallback: OAuthTokenVerifier = {
      async verifyAccessToken() {
        fallbackCalled = true;
        return { token, clientId: "fallback", scopes: [] };
      },
    };
    const composed = composeTokenVerifiers(verifier, fallback);

    await assert.rejects(() => composed.verifyAccessToken(token), AuthUnavailableError);
    assert.equal(fallbackCalled, false);

    const server = createServer((_req, res) => {
      res.statusCode = 500;
      res.end("upstream failure");
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const address = server.address();

    assert.ok(address && typeof address !== "string");

    const remoteVerifier = createExternalJwtVerifier({
      issuer,
      audience,
      jwksUri: `http://127.0.0.1:${address.port}/keys`,
    });

    try {
      await assert.rejects(() => remoteVerifier.verifyAccessToken(token), AuthUnavailableError);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe("withExpectedSubject", () => {
  it("accepts matching subjects and rejects mismatches without leaking them", async () => {
    const base: OAuthTokenVerifier = {
      async verifyAccessToken(token) {
        if (token === "missing-subject") {
          return { token, clientId: "c", scopes: [] };
        }

        return {
          token,
          clientId: "c",
          scopes: [],
          extra: { subject: token === "ok" ? "user-1" : "secret-user-2" },
        };
      },
    };
    const verifier = withExpectedSubject(base, "user-1");

    assert.equal((await verifier.verifyAccessToken("ok")).extra?.subject, "user-1");

    for (const token of ["mismatch", "missing-subject"]) {
      await assert.rejects(
        () => verifier.verifyAccessToken(token),
        (err: unknown) =>
          err instanceof OAuthError &&
          err.code === OAuthErrorCode.InvalidToken &&
          !err.message.includes("user-1") &&
          !err.message.includes("secret-user-2"),
      );
    }

    const failing: OAuthTokenVerifier = {
      async verifyAccessToken() {
        throw new AuthUnavailableError();
      },
    };

    await assert.rejects(
      () => withExpectedSubject(failing, "user-1").verifyAccessToken("any"),
      AuthUnavailableError,
    );
  });
});

describe("resolveDevJwtAuth", () => {
  it("returns undefined when the env var is missing or blank", () => {
    const issuer = "https://auth.heliasar.test/";
    const publicBaseUrl = "http://127.0.0.1:8787";

    assert.equal(resolveDevJwtAuth({ issuer, publicBaseUrl, env: {} }), undefined);
    assert.equal(
      resolveDevJwtAuth({
        issuer,
        publicBaseUrl,
        env: { MCP_DEV_JWKS_URL: "" },
      }),
      undefined,
    );
    assert.equal(
      resolveDevJwtAuth({
        issuer,
        publicBaseUrl,
        env: { MCP_DEV_JWKS_URL: "   \t\n" },
      }),
      undefined,
    );
    assert.equal(
      resolveDevJwtAuth({
        issuer,
        publicBaseUrl: "https://not-a-loopback.example",
        env: {},
      }),
      undefined,
    );
  });

  it("builds the dev external-jwt config for valid loopback URLs and custom env names", () => {
    const issuer = new URL("https://auth.heliasar.test/realms/dev");
    const result = resolveDevJwtAuth({
      issuer,
      publicBaseUrl: "http://127.0.0.1:8787/",
      expectedSubject: "dev-user",
      requiredScopes: ["mail:read"],
      scopesSupported: ["mail:read", "mail:write"],
      env: { MCP_DEV_JWKS_URL: "http://127.0.0.1:9999/.well-known/jwks.json" },
    });

    assert.deepEqual(result, {
      mode: "external-jwt",
      issuer,
      jwksUri: "http://127.0.0.1:9999/.well-known/jwks.json",
      expectedSubject: "dev-user",
      requiredScopes: ["mail:read"],
      scopesSupported: ["mail:read", "mail:write"],
      algorithms: ["EdDSA", "RS256"],
    });

    const minimal = resolveDevJwtAuth({
      issuer: "https://auth.heliasar.test/",
      publicBaseUrl: new URL("http://[::1]:8787/"),
      envVar: "CUSTOM_JWKS",
      env: { CUSTOM_JWKS: "http://[::1]:9000/keys" },
    });

    assert.deepEqual(minimal, {
      mode: "external-jwt",
      issuer: "https://auth.heliasar.test/",
      jwksUri: "http://[::1]:9000/keys",
      expectedSubject: undefined,
      requiredScopes: undefined,
      scopesSupported: undefined,
      algorithms: ["EdDSA", "RS256"],
    });

    for (const publicBaseUrl of [
      "http://127.0.0.1:8787",
      "http://127.0.0.1:8787/",
      "http://127.0.0.1:80",
      new URL("http://127.0.0.1:8787"),
      "http://[::1]:8787",
      new URL("http://[::1]:8787/"),
    ] as const) {
      assert.ok(
        resolveDevJwtAuth({
          issuer: "https://auth.heliasar.test/",
          publicBaseUrl,
          env: { MCP_DEV_JWKS_URL: "http://127.0.0.1:9000/keys" },
        }),
      );
    }

    for (const jwksUri of [
      "http://127.0.0.1:9000/keys",
      "http://127.0.0.1:9000/",
      "http://127.0.0.1:80/keys",
      "http://[::1]:9000/keys",
    ]) {
      assert.equal(
        resolveDevJwtAuth({
          issuer: "https://auth.heliasar.test/",
          publicBaseUrl: "http://127.0.0.1:8787",
          env: { MCP_DEV_JWKS_URL: jwksUri },
        })?.jwksUri,
        jwksUri,
      );
    }
  });

  it("rejects invalid publicBaseUrl values when development auth is enabled", () => {
    for (const publicBaseUrl of [
      "not a url",
      "https://127.0.0.1:8787",
      "http://localhost:8787",
      "http://127.0.0.1",
      "http://127.0.0.1:0",
      "http://127.0.0.1:8787/subpath",
      "http://127.0.0.1:8787/?query=1",
      "http://127.0.0.1:8787/#fragment",
      "http://user:pass@127.0.0.1:8787",
      "http://user@127.0.0.1:8787",
      "http://0.0.0.0:8787",
      "http://example.com:8787",
      "http://127.1:8787",
      "http://127.0.0.1:65536",
      new URL("http://localhost:8787"),
      new URL("http://127.0.0.1:8787/subpath"),
    ] as const) {
      assert.throws(
        () =>
          resolveDevJwtAuth({
            issuer: "https://auth.heliasar.test/",
            publicBaseUrl,
            env: { MCP_DEV_JWKS_URL: "http://127.0.0.1:9000/keys" },
          }),
        /publicBaseUrl/,
        String(publicBaseUrl),
      );
    }
  });

  it("rejects invalid MCP_DEV_JWKS_URL values", () => {
    for (const jwksUri of [
      "file:///keys",
      "https://127.0.0.1:8000/keys",
      "http://localhost:8000/keys",
      "http://127.1:8000/keys",
      "http://0.0.0.0:8000/keys",
      "http://[::]:8000/keys",
      "http://127.0.0.1/keys",
      "http://127.0.0.1:0/keys",
      "http://127.0.0.1:65536/keys",
      "http://127.0.0.1:08000/keys",
      "http://127.0.0.1:8000@other.example/keys",
      "http://user@127.0.0.1:8000/keys",
      "http://127.0.0.1:8000/keys?query",
      "http://127.0.0.1:8000/keys#fragment",
      "http://127.0.0.1:8000/ke ys",
      "http://127.0.0.1:8000/../keys",
      "http://127.0.0.1:8000/./keys",
      "http://127.0.0.1:8000/%zz",
      "http://127.0.0.1:8000",
    ]) {
      assert.throws(
        () =>
          resolveDevJwtAuth({
            issuer: "https://auth.heliasar.test/",
            publicBaseUrl: "http://127.0.0.1:8787",
            env: { MCP_DEV_JWKS_URL: jwksUri },
          }),
        /MCP_DEV_JWKS_URL/,
        jwksUri,
      );
    }
  });
});
