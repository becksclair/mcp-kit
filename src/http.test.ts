import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { McpServer, OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import type { OAuthTokenVerifier } from "@modelcontextprotocol/server";
import { generateKeyPair, SignJWT } from "jose";
import { z } from "zod";
import {
  AuthUnavailableError,
  clientLabel,
  createMcpHttpApp,
  mintHeadlessOAuth,
  serveMcpApp,
  writeOAuthBundle,
} from "./index.js";

function createEchoMcpServer(): McpServer {
  const server = new McpServer({ name: "echo-test", version: "0.1.0" });
  server.registerTool(
    "echo",
    {
      description: "Echo a message back.",
      inputSchema: { message: z.string() },
    },
    async ({ message }) => ({
      content: [{ type: "text", text: message }],
      structuredContent: { echoed: message },
    }),
  );

  return server;
}

async function callMcpTool(baseUrl: string, token: string, message: string): Promise<Response> {
  return fetch(`${baseUrl}/mcp`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json, text/event-stream",
      Authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "echo", arguments: { message } },
    }),
  });
}

function makeAuthShapeRuntime(verifier: OAuthTokenVerifier, requiredScopes?: string[]) {
  return createMcpHttpApp({
    serviceName: "Auth Shape MCP",
    version: "0.1.0",
    publicBaseUrl: "http://127.0.0.1",
    createServer: createEchoMcpServer,
    auth: { mode: "custom", verifier, requiredScopes },
  });
}

function rawGet(
  url: string,
  headers: Record<string, string | string[]>,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(new URL(url), { method: "GET", headers }, (res) => {
      let body = "";

      res.setEncoding("utf8");
      res.on("data", (chunk) => {
        body += chunk;
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body }));
    });

    req.on("error", reject);
    req.end();
  });
}

describe("clientLabel", () => {
  it("labels OpenAI and Grok clients case-insensitively and defaults to other", () => {
    assert.equal(clientLabel({ "user-agent": "OpenAI-MCP/1.0" }), "openai");
    assert.equal(clientLabel({ "user-agent": "grok-connectors-manager/2" }), "grok");
    assert.equal(clientLabel({ "user-agent": ["curl/8", "GROK-agent"] }), "grok");
    assert.equal(clientLabel({ "user-agent": "grok openai" }), "openai");
    assert.equal(clientLabel({ "user-agent": "curl/8.0" }), "other");
    assert.equal(clientLabel({}), "other");
  });
});

describe("createMcpHttpApp + serveMcpApp", () => {
  it("registers only public clients through the embedded OAuth endpoint", async () => {
    const runtime = createMcpHttpApp({
      serviceName: "Registration Test",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: {
        mode: "embedded",
        dbPath: ":memory:",
        ownerToken: "test-owner",
        scopesSupported: ["echo:read"],
        maxClients: 2,
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });
    const register = (metadata: Record<string, unknown>) =>
      fetch(`${running.url}/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ redirect_uris: ["http://127.0.0.1/callback"], ...metadata }),
      });

    try {
      for (const metadata of [
        { token_endpoint_auth_method: "client_secret_post" },
        { token_endpoint_auth_method: null },
        { client_secret: "test-secret" },
        { token_endpoint_auth_method: "none", client_secret: "" },
      ]) {
        const response = await register(metadata);

        assert.equal(response.status, 400, JSON.stringify(metadata));
        assert.equal((await response.json()).error, "invalid_client_metadata");
      }

      // Both slots must still be available after the rejected requests.
      for (const metadata of [{}, { token_endpoint_auth_method: "none" }]) {
        const response = await register(metadata);

        assert.equal(response.status, 201);
        assert.equal((await response.json()).token_endpoint_auth_method, "none");
      }
    } finally {
      await running.close();
    }
  });

  it("runs full embedded OAuth (headless + browser consent), static keys, and stateless MCP calls", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-kit-http-"));
    const ownerToken = "super-secret-owner-passphrase-1234";

    // Reserve a free port by binding once on port 0.
    const probe = await serveMcpApp(
      createMcpHttpApp({
        serviceName: "probe",
        version: "0.0.0",
        publicBaseUrl: "http://127.0.0.1",
        createServer: createEchoMcpServer,
        auth: { mode: "none" },
      }),
      { port: 0, registerSignals: false, cleanupIntervalMs: 0 },
    );
    const port = probe.port;
    await probe.close();

    const baseUrl = `http://127.0.0.1:${port}`;
    const logs: unknown[] = [];
    let cleanupCalls = 0;
    let closeCalls = 0;
    const runtime = createMcpHttpApp({
      serviceName: "Echo MCP",
      version: "1.2.3",
      publicBaseUrl: baseUrl,
      createServer: createEchoMcpServer,
      auth: {
        mode: "embedded",
        dbPath: join(dir, "oauth.db"),
        ownerToken,
        scopesSupported: ["echo:read"],
        disableRateLimit: true,
      },
      staticKeys: join(dir, "keys.db"),
      onLog: (event) => logs.push(event),
      onCleanup: () => {
        cleanupCalls += 1;
      },
      onClose: () => {
        closeCalls += 1;
      },
    });
    const running = await serveMcpApp(runtime, {
      port,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      // Unauthenticated MCP calls get 401 with RFC 9728 WWW-Authenticate header.
      const unauth = await fetch(`${baseUrl}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });

      assert.equal(unauth.status, 401);
      assert.match(
        unauth.headers.get("www-authenticate") ?? "",
        /resource_metadata="http:\/\/127\.0\.0\.1:\d+\/\.well-known\/oauth-protected-resource\/mcp"/,
      );

      // GET and DELETE /mcp answer 405 Allow: POST.
      const getMcp = await fetch(`${baseUrl}/mcp`);

      assert.equal(getMcp.status, 405);
      assert.equal(getMcp.headers.get("allow"), "POST");

      // Headless OAuth mint works end-to-end against the embedded server.
      const bundle = await mintHeadlessOAuth({
        baseUrl,
        ownerToken,
        clientName: "Test Headless Client",
      });

      assert.ok(bundle.tokens.access_token);
      assert.ok(bundle.tokens.refresh_token);

      const protectedResource = await (
        await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`)
      ).json();

      assert.equal(bundle.metadata.issuer, `${baseUrl}/`);
      assert.deepEqual(protectedResource.authorization_servers, [bundle.metadata.issuer]);

      // Persist OAuth bundle atomically and verify written contents.
      const bundlePath = join(dir, "oauth-bundle.json");
      await writeOAuthBundle(bundlePath, bundle);

      assert.equal(
        JSON.parse(readFileSync(bundlePath, "utf8")).tokens.access_token,
        bundle.tokens.access_token,
      );

      // Call the MCP tool using the minted OAuth access token.
      const toolRes = await callMcpTool(baseUrl, bundle.tokens.access_token, "hello oauth");
      const toolJson = (await toolRes.json()) as {
        result: { structuredContent: { echoed: string } };
      };

      assert.equal(toolRes.status, 200);
      assert.equal(toolJson.result.structuredContent.echoed, "hello oauth");

      // Browser consent flow returns RFC 9207 `iss` and exchanges code cleanly.
      const verifier = "b".repeat(48);
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const authUrl = new URL(`${baseUrl}/authorize`);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("client_id", bundle.client.client_id);
      authUrl.searchParams.set("redirect_uri", "http://127.0.0.1:19877/callback");
      authUrl.searchParams.set("code_challenge", challenge);
      authUrl.searchParams.set("code_challenge_method", "S256");
      authUrl.searchParams.set("state", "browser-state");
      const consentGet = await fetch(authUrl);
      const consentHtml = await consentGet.text();
      const flowMatch = /name="flow" value="([^"]+)"/.exec(consentHtml);
      const setCookie = consentGet.headers.get("set-cookie")?.split(";")[0] ?? "";

      assert.equal(consentGet.status, 200);
      assert.ok(flowMatch?.[1]);
      assert.ok(setCookie.startsWith("mcp-oauth="));

      const consentPost = await fetch(`${baseUrl}/authorize`, {
        method: "POST",
        redirect: "manual",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
          Cookie: setCookie,
        },
        body: new URLSearchParams({ flow: flowMatch[1], owner_token: ownerToken }),
      });
      const callbackUrl = new URL(consentPost.headers.get("location") ?? "");

      assert.equal(consentPost.status, 303);
      assert.equal(callbackUrl.searchParams.get("iss"), `${baseUrl}/`);
      assert.equal(callbackUrl.searchParams.get("state"), "browser-state");
      assert.ok(callbackUrl.searchParams.get("code"));

      // Static API key also unlocks `/mcp` through composite bearer verification.
      const issuedKey = runtime.staticKeyStore!.issueKey({
        label: "local-cli",
        scopes: ["echo:read"],
      });
      const staticRes = await callMcpTool(baseUrl, issuedKey.key, "hello static");
      const staticJson = (await staticRes.json()) as {
        result: { structuredContent: { echoed: string } };
      };

      assert.equal(staticRes.status, 200);
      assert.equal(staticJson.result.structuredContent.echoed, "hello static");

      // Health endpoint reports service and version, and logs captured requests.
      const health = (await (await fetch(`${baseUrl}/healthz`)).json()) as {
        ok: boolean;
        service: string;
        version: string;
      };

      assert.deepEqual(health, { ok: true, service: "Echo MCP", version: "1.2.3" });
      assert.ok(logs.length > 0);
      assert.equal(cleanupCalls, 1);
      assert.equal(closeCalls, 0);
    } finally {
      await running.close();
      rmSync(dir, { recursive: true, force: true });
    }

    assert.equal(closeCalls, 1);
  });

  const origin = "https://auth.heliasar.com";
  const tenant = `${origin}/tenant/`;
  for (const [issuer, expectedIssuer, wrongIssuer] of [
    [origin, origin, `${origin}/`],
    [new URL(origin), origin, `${origin}/`],
    [`${origin}/`, `${origin}/`, origin],
    [new URL(tenant), tenant, `${origin}/tenant`],
  ] as const) {
    it(`matches and advertises the exact external issuer for ${typeof issuer} ${issuer}`, async () => {
      const { publicKey, privateKey } = await generateKeyPair("EdDSA");
      const runtime = createMcpHttpApp({
        serviceName: "External JWT MCP",
        version: "0.1.0",
        publicBaseUrl: "https://mcp.example.test",
        createServer: createEchoMcpServer,
        auth: {
          mode: "external-jwt",
          issuer,
          requiredScopes: ["echo:read"],
          getKey: async () => publicKey,
        },
      });
      const running = await serveMcpApp(runtime, {
        port: 0,
        registerSignals: false,
        cleanupIntervalMs: 0,
      });

      const sign = (iss: string) =>
        new SignJWT({ scope: "echo:read", azp: "external-client" })
          .setProtectedHeader({ alg: "EdDSA", typ: "at+jwt" })
          .setIssuer(iss)
          .setAudience(runtime.resourceUrl.href)
          .setExpirationTime("5m")
          .sign(privateKey);

      try {
        const prm = await (
          await fetch(`${running.url}/.well-known/oauth-protected-resource/mcp`)
        ).json();

        assert.equal(prm.resource, "https://mcp.example.test/mcp");
        assert.deepEqual(prm.authorization_servers, [expectedIssuer]);

        const accepted = await callMcpTool(running.url, await sign(expectedIssuer), "hello jwt");

        assert.equal(accepted.status, 200);
        assert.equal((await accepted.json()).result.structuredContent.echoed, "hello jwt");

        const rejected = await callMcpTool(running.url, await sign(wrongIssuer), "wrong issuer");

        assert.equal(rejected.status, 401);
      } finally {
        await running.close();
      }
    });
  }

  it("returns 503 temporarily_unavailable when bearer verification is unavailable", async () => {
    const unusual = new AuthUnavailableError();
    const verifier: OAuthTokenVerifier = {
      async verifyAccessToken() {
        throw unusual;
      },
    };
    const runtime = createMcpHttpApp({
      serviceName: "Unavailable Auth MCP",
      version: "0.1.0",
      publicBaseUrl: "https://mcp.example.test",
      createServer: createEchoMcpServer,
      auth: { mode: "custom", verifier },
      configureApp: (app, { bearerAuth }) => {
        assert.ok(bearerAuth);

        app.get("/protected", bearerAuth, (_req, res) => {
          res.json({ ok: true });
        });
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      for (const target of ["/mcp", "/protected"]) {
        const response = await fetch(`${running.url}${target}`, {
          method: target === "/mcp" ? "POST" : "GET",
          headers: {
            Authorization: "Bearer token-1",
            "Content-Type": "application/json",
          },
          ...(target === "/mcp" ? { body: JSON.stringify({ jsonrpc: "2.0", id: 1 }) } : {}),
        });

        assert.equal(response.status, 503);
        assert.equal(response.headers.get("retry-after"), "5");
        assert.deepEqual(await response.json(), {
          error: "temporarily_unavailable",
          error_description: "Authentication service unavailable",
        });
      }
    } finally {
      await running.close();
    }
  });

  it("maps an external JWKS HTTP error to 503 temporarily_unavailable", async () => {
    const jwksServer = createHttpServer((_req, res) => {
      res.statusCode = 500;
      res.end("upstream failure");
    });
    await new Promise<void>((resolve) => jwksServer.listen(0, "127.0.0.1", () => resolve()));
    const address = jwksServer.address();

    assert.ok(address && typeof address !== "string");

    const { privateKey } = await generateKeyPair("EdDSA");
    const runtime = createMcpHttpApp({
      serviceName: "Outage MCP",
      version: "0.1.0",
      publicBaseUrl: "https://mcp.example.test",
      createServer: createEchoMcpServer,
      auth: {
        mode: "external-jwt",
        issuer: "https://auth.example.test/",
        jwksUri: `http://127.0.0.1:${address.port}/keys`,
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const token = await new SignJWT({ scope: "echo:read" })
        .setProtectedHeader({ alg: "EdDSA", kid: "k1" })
        .setIssuer("https://auth.example.test/")
        .setAudience(runtime.resourceUrl.href)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
      const response = await callMcpTool(running.url, token, "outage");

      assert.equal(response.status, 503);
      assert.equal(response.headers.get("retry-after"), "5");
      assert.deepEqual(await response.json(), {
        error: "temporarily_unavailable",
        error_description: "Authentication service unavailable",
      });
    } finally {
      await running.close();
      await new Promise<void>((resolve) => jwksServer.close(() => resolve()));
    }
  });

  it("preserves OAuthError and unexpected error responses from bearer verification", async () => {
    const invalidVerifier: OAuthTokenVerifier = {
      async verifyAccessToken() {
        throw new OAuthError(OAuthErrorCode.InvalidToken, "custom invalid token");
      },
    };
    const scopeVerifier: OAuthTokenVerifier = {
      async verifyAccessToken(token) {
        return {
          token,
          clientId: "client",
          scopes: [],
          expiresAt: Date.now() / 1000 + 60,
          resource: new URL("http://127.0.0.1/mcp"),
        };
      },
    };
    const unexpectedVerifier: OAuthTokenVerifier = {
      async verifyAccessToken() {
        throw new Error("unexpected database failure");
      },
    };

    const cases: Array<
      [OAuthTokenVerifier, string[] | undefined, (response: Response) => Promise<void>]
    > = [
      [
        invalidVerifier,
        undefined,
        async (response: Response) => {
          assert.equal(response.status, 401);
          assert.match(
            response.headers.get("www-authenticate") ?? "",
            /^Bearer error="invalid_token", error_description="custom invalid token", resource_metadata="http:\/\/127\.0\.0\.1\/\.well-known\/oauth-protected-resource\/mcp"$/,
          );
          assert.deepEqual(await response.json(), {
            error: "invalid_token",
            error_description: "custom invalid token",
          });
        },
      ],
      [
        scopeVerifier,
        ["admin"],
        async (response: Response) => {
          assert.equal(response.status, 403);
          assert.match(
            response.headers.get("www-authenticate") ?? "",
            /^Bearer error="insufficient_scope", error_description="Insufficient scope", scope="admin", resource_metadata="http:\/\/127\.0\.0\.1\/\.well-known\/oauth-protected-resource\/mcp"$/,
          );
          assert.deepEqual(await response.json(), {
            error: "insufficient_scope",
            error_description: "Insufficient scope",
          });
        },
      ],
      [
        unexpectedVerifier,
        undefined,
        async (response: Response) => {
          assert.equal(response.status, 500);
          assert.equal(response.headers.get("www-authenticate"), null);
          assert.deepEqual(await response.json(), {
            error: "server_error",
            error_description: "Internal Server Error",
          });
        },
      ],
    ];

    for (const [verifier, scopes, check] of cases) {
      const runtime = makeAuthShapeRuntime(verifier, scopes);
      const running = await serveMcpApp(runtime, {
        port: 0,
        registerSignals: false,
        cleanupIntervalMs: 0,
      });

      try {
        const response = await fetch(`${running.url}/mcp`, {
          method: "POST",
          headers: {
            Authorization: "Bearer token-1",
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1 }),
        });

        await check(response);
      } finally {
        await running.close();
      }
    }
  });

  it("enforces sameOrigin for exact public Origin and supports excluded path prefixes", async () => {
    const runtime = createMcpHttpApp({
      serviceName: "Same Origin MCP",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: { mode: "none" },
      sameOrigin: {
        excludePaths: ["/healthz", "/prefix/", "/exact"],
      },
      configureApp: (app) => {
        for (const path of [
          "/app-ok",
          "/healthz/deep",
          "/exact",
          "/exact/more",
          "/prefix/thing",
          "/prefix",
          "/prefix-other",
        ]) {
          app.get(path, (_req, res) => {
            res.json({ ok: true });
          });
        }
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });
    const allowedOrigin = "http://127.0.0.1";

    try {
      const allowedHeaders: Array<Record<string, string>> = [{}, { Origin: allowedOrigin }];
      for (const headers of allowedHeaders) {
        const response = await fetch(`${running.url}/app-ok`, { headers });

        assert.equal(response.status, 200, JSON.stringify(headers));
      }

      for (const blockedOrigin of [
        "https://evil.example",
        `${allowedOrigin}/`,
        "null",
        "not a url",
        "http://localhost",
      ]) {
        const response = await fetch(`${running.url}/app-ok`, {
          headers: { Origin: blockedOrigin },
        });

        assert.equal(response.status, 403, blockedOrigin);
        assert.deepEqual(await response.json(), { error: "forbidden_origin" });
      }

      const duplicate = await rawGet(`${running.url}/app-ok`, {
        Origin: [allowedOrigin, "https://evil.example"],
      });

      assert.equal(duplicate.status, 403);
      assert.equal(JSON.parse(duplicate.body).error, "forbidden_origin");

      for (const path of [
        "/healthz",
        "/healthz/deep",
        "/exact",
        "/exact/more",
        "/prefix/",
        "/prefix/thing",
      ]) {
        const response = await fetch(`${running.url}${path}`, {
          headers: { Origin: "https://evil.example" },
        });

        assert.notEqual(response.status, 403, path);
      }

      for (const path of ["/exactly", "/prefix", "/prefix-other"]) {
        const response = await fetch(`${running.url}${path}`, {
          headers: { Origin: "https://evil.example" },
        });

        assert.equal(response.status, 403, path);
      }
    } finally {
      await running.close();
    }

    const strictRuntime = createMcpHttpApp({
      serviceName: "Strict Origin MCP",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: { mode: "none" },
      sameOrigin: true,
    });
    const strictRunning = await serveMcpApp(strictRuntime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const blocked = await fetch(`${strictRunning.url}/healthz`, {
        headers: { Origin: "https://evil.example" },
      });

      assert.equal(blocked.status, 403);
    } finally {
      await strictRunning.close();
    }
  });

  it("sets Retry-After: 1 on 503 server_busy responses", async () => {
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const runtime = createMcpHttpApp({
      serviceName: "Busy MCP",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: { mode: "none" },
      maxConcurrentRequests: 1,
      configureApp: (app) => {
        app.get("/slow", async (_req, res) => {
          markStarted();
          await gate;
          res.json({ ok: true });
        });
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const slow = fetch(`${running.url}/slow`);
      await started;

      const busy = await fetch(`${running.url}/healthz`);

      assert.equal(busy.status, 503);
      assert.equal(busy.headers.get("retry-after"), "1");
      assert.deepEqual(await busy.json(), { error: "server_busy" });

      release();

      assert.equal((await slow).status, 200);
    } finally {
      release();
      await running.close();
    }
  });

  it("supports a custom healthCheck while keeping Cache-Control: no-store", async () => {
    let healthy = false;
    const runtime = createMcpHttpApp({
      serviceName: "Health MCP",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: { mode: "none" },
      healthCheck: async () => {
        if (!healthy) return { status: 503, body: { ok: false, reason: "dependency down" } };

        return { body: { ok: true, detail: "all good" } };
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const down = await fetch(`${running.url}/healthz`);

      assert.equal(down.status, 503);
      assert.equal(down.headers.get("cache-control"), "no-store");
      assert.deepEqual(await down.json(), { ok: false, reason: "dependency down" });

      healthy = true;
      const up = await fetch(`${running.url}/healthz`);

      assert.equal(up.status, 200);
      assert.equal(up.headers.get("cache-control"), "no-store");
      assert.deepEqual(await up.json(), { ok: true, detail: "all good" });
    } finally {
      await running.close();
    }
  });

  it("enforces requestTimeoutMs with 504 request_timeout only before headers are sent", async () => {
    let markSlowStarted!: () => void;
    const slowStarted = new Promise<void>((resolve) => {
      markSlowStarted = resolve;
    });
    let releaseSlow!: () => void;
    const slowGate = new Promise<void>((resolve) => {
      releaseSlow = resolve;
    });
    const runtime = createMcpHttpApp({
      serviceName: "Timeout MCP",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: { mode: "none" },
      requestTimeoutMs: 40,
      configureApp: (app) => {
        app.get("/slow", async (_req, res) => {
          markSlowStarted();
          await slowGate;
          if (!res.headersSent) res.json({ ok: true });
        });
        app.get("/stream", async (_req, res) => {
          res.status(200).type("text").flushHeaders();
          await new Promise((resolve) => setTimeout(resolve, 80));
          res.end("done");
        });
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const slow = fetch(`${running.url}/slow`);
      await slowStarted;
      const timedOut = await slow;

      assert.equal(timedOut.status, 504);
      assert.deepEqual(await timedOut.json(), { error: "request_timeout" });

      releaseSlow();

      const streamed = await fetch(`${running.url}/stream`);

      assert.equal(streamed.status, 200);
      assert.equal(await streamed.text(), "done");

      const fast = await fetch(`${running.url}/healthz`);

      assert.equal(fast.status, 200);
    } finally {
      releaseSlow();
      await running.close();
    }
  });

  it("ignores non-positive or non-finite requestTimeoutMs values", async () => {
    for (const requestTimeoutMs of [0, -10, Number.NaN, Number.POSITIVE_INFINITY]) {
      const runtime = createMcpHttpApp({
        serviceName: "No Timeout MCP",
        version: "0.1.0",
        publicBaseUrl: "http://127.0.0.1",
        createServer: createEchoMcpServer,
        auth: { mode: "none" },
        requestTimeoutMs,
      });
      const running = await serveMcpApp(runtime, {
        port: 0,
        registerSignals: false,
        cleanupIntervalMs: 0,
      });

      try {
        const response = await fetch(`${running.url}/healthz`);

        assert.equal(response.status, 200, String(requestTimeoutMs));
      } finally {
        await running.close();
      }
    }
  });

  it("adds clientLabel to request log events", async () => {
    const logs: Array<{ path: string; clientLabel?: string }> = [];
    const runtime = createMcpHttpApp({
      serviceName: "Log Label MCP",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: { mode: "none" },
      onLog: (event) => logs.push(event),
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      for (const agent of ["OpenAI-MCP/1.0", "grok-connectors-manager/2", "curl/8"]) {
        await fetch(`${running.url}/healthz`, { headers: { "user-agent": agent } });
      }

      await new Promise((resolve) => setTimeout(resolve, 20));

      const labels = logs
        .filter((event) => event.path === "/healthz")
        .map((event) => event.clientLabel);

      assert.deepEqual(labels, ["openai", "grok", "other"]);
    } finally {
      await running.close();
    }
  });

  it("stops built-in async handlers cleanly after requestTimeoutMs responds 504", async () => {
    let downstreamRan = false;
    let serverClosed = false;
    const runtime = createMcpHttpApp({
      serviceName: "Async Timeout MCP",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      requestTimeoutMs: 30,
      auth: {
        mode: "custom",
        verifier: {
          async verifyAccessToken(token) {
            if (token === "slow-auth") {
              await new Promise((resolve) => setTimeout(resolve, 90));
            }

            return {
              token,
              clientId: "test",
              scopes: [],
              expiresAt: Math.floor(Date.now() / 1000) + 300,
              resource: new URL("http://127.0.0.1/mcp"),
            };
          },
        },
      },
      healthCheck: async () => {
        await new Promise((resolve) => setTimeout(resolve, 90));
        return { body: { ok: true } };
      },
      createServer: async () => {
        await new Promise((resolve) => setTimeout(resolve, 90));
        return {
          connect: async () => {
            downstreamRan = true;
          },
          close: async () => {
            serverClosed = true;
          },
        };
      },
      configureApp: (app, { bearerAuth }) => {
        app.get("/protected", bearerAuth!, (_req, res) => {
          downstreamRan = true;
          res.json({ ok: true });
        });
        app.get("/late-write", async (_req, res) => {
          await new Promise((resolve) => setTimeout(resolve, 70));
          res.json({ late: true });
        });
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const [healthRes, authRes, mcpRes, lateRes] = await Promise.all([
        fetch(`${running.url}/healthz`),
        fetch(`${running.url}/protected`, { headers: { Authorization: "Bearer slow-auth" } }),
        fetch(`${running.url}/mcp`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer fast-auth",
          },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        }),
        fetch(`${running.url}/late-write`),
      ]);

      assert.equal(healthRes.status, 504);
      assert.equal(authRes.status, 504);
      assert.equal(mcpRes.status, 504);
      assert.equal(lateRes.status, 504);
      assert.deepEqual(await lateRes.json(), { error: "request_timeout" });

      await new Promise((resolve) => setTimeout(resolve, 120));

      assert.equal(downstreamRan, false);
      assert.equal(serverClosed, true);
    } finally {
      await running.close();
    }
  });

  it("reads mixed-case User-Agent keys in clientLabel", () => {
    assert.equal(clientLabel({ "User-Agent": "OpenAI-MCP/1.0" }), "openai");
    assert.equal(clientLabel({ "USER-AGENT": "Grok-Bot/1.0" }), "grok");
  });

  it("swallows async onCleanup rejections and preserves undefined rejections in onClose", async () => {
    let rejectedCaught = false;
    const runtime = createMcpHttpApp({
      serviceName: "Lifecycle Test",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: createEchoMcpServer,
      auth: { mode: "none" },
      onCleanup: async () => {
        throw new Error("transient cleanup failure");
      },
      onClose: () => Promise.reject(),
    });

    runtime.cleanup();
    await new Promise((resolve) => setImmediate(resolve));

    try {
      await runtime.close();
    } catch (error) {
      rejectedCaught = true;

      assert.equal(error, undefined);
    }

    assert.equal(rejectedCaught, true);
  });
});
