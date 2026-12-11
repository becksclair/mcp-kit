import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { McpServer } from "@modelcontextprotocol/server";
import { generateKeyPair, SignJWT } from "jose";
import { z } from "zod";
import { createMcpHttpApp, mintHeadlessOAuth, serveMcpApp, writeOAuthBundle } from "./index.js";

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
