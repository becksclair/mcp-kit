import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { McpServer } from "@modelcontextprotocol/server";
import {
  MCP_EVENTS_PROTOCOL_VERSION,
  buildWidgetMeta,
  createMcpEventsHandler,
  createMcpHttpApp,
  currentEntryAssetFor,
  sendVerificationEcho,
  serveMcpApp,
  serveWidgetAssets,
  signWebhookPayload,
  verifyWebhookSignature,
} from "./index.js";

describe("widget helpers", () => {
  it("maps stale hashed entry assets to current build files and sets dual CSP metadata", async () => {
    const remapped = currentEntryAssetFor("/assets/index-oldhash123.js", [
      "assets/index-newhash999.js",
      "assets/index-newhash999.css",
    ]);

    assert.equal(remapped, "assets/index-newhash999.js");
    assert.equal(
      currentEntryAssetFor("/assets/index-newhash999.js", ["assets/index-newhash999.js"]),
      undefined,
    );

    const meta = buildWidgetMeta({
      publicBaseUrl: "https://vault.heliasar.test/mcp",
      extraConnectDomains: ["https://cdn.heliasar.test"],
    }) as {
      ui: { domain: string; csp: { connectDomains: string[] } };
      "openai/widgetDomain": string;
    };

    assert.equal(meta.ui.domain, "https://vault.heliasar.test");
    assert.equal(meta["openai/widgetDomain"], "https://vault.heliasar.test");
    assert.deepEqual(meta.ui.csp.connectDomains, [
      "https://vault.heliasar.test",
      "https://cdn.heliasar.test",
    ]);

    const dir = mkdtempSync(join(tmpdir(), "mcp-kit-widget-"));
    mkdirSync(join(dir, "assets"), { recursive: true });
    writeFileSync(join(dir, "assets", "index-newhash999.js"), "console.log('fresh');\n");

    const runtime = createMcpHttpApp({
      serviceName: "Widget Test",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: () => new McpServer({ name: "w", version: "0.1.0" }),
      auth: { mode: "none" },
      configureApp: (app) => {
        app.use(
          "/ui",
          serveWidgetAssets({ assetDir: dir, entryAssets: ["assets/index-newhash999.js"] }),
        );
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const stale = await fetch(`${running.url}/ui/assets/index-oldhash123.js`);

      assert.equal(stale.status, 200);
      assert.equal(stale.headers.get("cache-control"), "no-cache");
      assert.equal(stale.headers.get("access-control-allow-origin"), "*");
      assert.equal(await stale.text(), "console.log('fresh');\n");

      const current = await fetch(`${running.url}/ui/assets/index-newhash999.js`);

      assert.equal(current.status, 200);
      assert.match(current.headers.get("cache-control") ?? "", /immutable/);
    } finally {
      await running.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("MCP Events helpers", () => {
  it("handles server/discover, events/list, subscribe, unsubscribe, and signed webhook echo", async () => {
    const subscriptions = new Map<string, string>();
    const interceptRpc = createMcpEventsHandler({
      serverInfo: { name: "events-test", version: "1.0.0" },
      listEvents: () => [
        {
          name: "inbox.message",
          description: "New inbox message",
          delivery: ["webhook"],
          inputSchema: { type: "object", properties: {} },
          payloadSchema: { type: "object", properties: {} },
        },
      ],
      subscribe: (_req, params) => {
        subscriptions.set(params.delivery.url, params.name);
        return { id: "sub_1", refreshBefore: "2026-12-10T00:00:00.000Z" };
      },
      unsubscribe: (_req, params) => {
        subscriptions.delete(params.delivery.url);
      },
    });

    const runtime = createMcpHttpApp({
      serviceName: "Events Test",
      version: "1.0.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: () => new McpServer({ name: "e", version: "1.0.0" }),
      auth: { mode: "none" },
      interceptRpc,
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const discoverRes = await fetch(`${running.url}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "server/discover" }),
      });
      const discover = (await discoverRes.json()) as {
        result: { supportedVersions: string[]; capabilities: { events: object } };
      };

      assert.equal(discoverRes.status, 200);
      assert.ok(discover.result.supportedVersions.includes(MCP_EVENTS_PROTOCOL_VERSION));

      const subRes = await fetch(`${running.url}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "MCP-Protocol-Version": MCP_EVENTS_PROTOCOL_VERSION,
          "Mcp-Name": "inbox.message",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "events/subscribe",
          params: {
            name: "inbox.message",
            arguments: {},
            delivery: { mode: "webhook", url: "https://hook.test/cb", secret: "shh" },
          },
        }),
      });
      const subJson = (await subRes.json()) as { result: { id: string } };

      assert.equal(subJson.result.id, "sub_1");
      assert.equal(subscriptions.get("https://hook.test/cb"), "inbox.message");

      // Header mismatch returns -32043.
      const mismatchRes = await fetch(`${running.url}/mcp`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "MCP-Protocol-Version": MCP_EVENTS_PROTOCOL_VERSION,
          "Mcp-Name": "wrong.event",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "events/subscribe",
          params: {
            name: "inbox.message",
            delivery: { mode: "webhook", url: "https://hook.test/cb", secret: "shh" },
          },
        }),
      });
      const mismatch = (await mismatchRes.json()) as { error: { code: number } };

      assert.equal(mismatch.error.code, -32043);

      // Webhook signature and verification echo round-trip.
      const sig = signWebhookPayload("secret", '{"ok":true}');

      assert.equal(verifyWebhookSignature("secret", '{"ok":true}', sig), true);
      assert.equal(verifyWebhookSignature("wrong", '{"ok":true}', sig), false);

      await sendVerificationEcho("https://hook.test/verify", "sub_1", "hook-secret", {
        fetchImpl: async (_url, init) => {
          const body = String(init?.body ?? "");
          const headers = (init?.headers ?? {}) as Record<string, string>;
          const headerSig = headers["X-MCP-Signature-256"] ?? "";

          assert.equal(verifyWebhookSignature("hook-secret", body, headerSig), true);

          const parsed = JSON.parse(body) as { challenge: string };
          return new Response(JSON.stringify({ challenge: parsed.challenge }), { status: 200 });
        },
      });
    } finally {
      await running.close();
    }
  });
});
