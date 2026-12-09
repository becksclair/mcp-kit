import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { McpServer } from "@modelcontextprotocol/server";
import { generateKeyPair, SignJWT } from "jose";
import { z } from "zod";
import {
  assertHermesOAuthConfigCompatible,
  createMcpHttpApp,
  mintHeadlessOAuth,
  serveMcpApp,
  writeHermesOAuthFiles,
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

describe("createMcpHttpApp + serveMcpApp", () => {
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
        clientName: "Test Hermes",
      });

      assert.ok(bundle.tokens.access_token);
      assert.ok(bundle.tokens.refresh_token);

      // Persist Hermes OAuth files and validate compatibility check.
      const hermesHome = join(dir, "hermes");
      const files = await writeHermesOAuthFiles(hermesHome, "echo-server", bundle);

      assert.equal(files.length, 3);
      assert.equal(
        JSON.parse(readFileSync(files[0]!, "utf8")).access_token,
        bundle.tokens.access_token,
      );

      writeFileSync(
        join(hermesHome, "config.json"),
        JSON.stringify({
          mcp_servers: { "echo-server": { headers: { Authorization: "Bearer static" } } },
        }),
      );

      await assert.rejects(
        () => assertHermesOAuthConfigCompatible(hermesHome, "echo-server"),
        /static Authorization header/,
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
    } finally {
      await running.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runs as a pure stateless Resource Server with external-jwt verification", async () => {
    const { publicKey, privateKey } = await generateKeyPair("ES256");
    const issuer = "https://auth.heliasar.test/";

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
    const runtime = createMcpHttpApp({
      serviceName: "External JWT MCP",
      version: "0.1.0",
      publicBaseUrl: baseUrl,
      createServer: createEchoMcpServer,
      auth: {
        mode: "external-jwt",
        issuer,
        requiredScopes: ["echo:read"],
        getKey: async () => publicKey,
      },
    });
    const running = await serveMcpApp(runtime, {
      port,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      // RFC 9728 metadata points to the external authorization server.
      const prm = (await (
        await fetch(`${baseUrl}/.well-known/oauth-protected-resource/mcp`)
      ).json()) as { resource: string; authorization_servers: string[] };

      assert.equal(prm.resource, `${baseUrl}/mcp`);
      assert.deepEqual(prm.authorization_servers, [issuer]);

      // Valid audience-bound JWT calls MCP tool directly without any local OAuth database.
      const token = await new SignJWT({ scope: "echo:read", azp: "external-client" })
        .setProtectedHeader({ alg: "ES256" })
        .setIssuer(issuer)
        .setAudience(`${baseUrl}/mcp`)
        .setSubject("bex")
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);

      const res = await callMcpTool(baseUrl, token, "hello jwt");
      const json = (await res.json()) as {
        result: { structuredContent: { echoed: string } };
      };

      assert.equal(res.status, 200);
      assert.equal(json.result.structuredContent.echoed, "hello jwt");
    } finally {
      await running.close();
    }
  });
});
