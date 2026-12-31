import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it } from "node:test";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { McpServer } from "@modelcontextprotocol/server";
import {
  MCP_EVENTS_PROTOCOL_VERSION,
  McpEventsRpcError,
  createMcpEventsHandler,
  createMcpHttpApp,
  sendVerificationEcho,
  serveMcpApp,
  signWebhook,
} from "./index.js";
import type { McpEventSubscribeParams } from "./index.js";

const EVENT = "inbox.message";
const SECRET = `whsec_${Buffer.alloc(32, 7).toString("base64")}`;

interface Rpc {
  result?: Record<string, any>;
  error?: { code: number; message: string; data?: { reason?: string } };
}

function createTestServer() {
  const server = new McpServer({ name: "events-test", version: "1.0.0" });
  server.registerTool("read_mail", { description: "Read mail" }, async () => ({
    content: [{ type: "text", text: "full message" }],
  }));

  return server;
}

/** Runs a connector over HTTP. `events: false` omits the events handler. */
async function withConnector(
  fn: (context: {
    url: string;
    subscriptions: Map<string, McpEventSubscribeParams>;
    post: (method: string, version?: string, params?: object, name?: string) => Promise<Response>;
    rpc: (method: string, version?: string, params?: object, name?: string) => Promise<Rpc>;
  }) => Promise<void>,
  options: { events?: boolean } = {},
) {
  const subscriptions = new Map<string, McpEventSubscribeParams>();
  const handler = createMcpEventsHandler({
    serverInfo: { name: "events-test", version: "1.0.0" },
    listEvents: () => [
      {
        name: EVENT,
        description: "New inbox message",
        delivery: ["webhook"],
        inputSchema: { type: "object", properties: {} },
        payloadSchema: { type: "object", properties: {} },
      },
    ],
    subscribe: async (_req, params) => {
      await sendVerificationEcho(params.delivery.url, "sub_1", params.delivery.secret);
      subscriptions.set("sub_1", params);
      return { id: "sub_1", refreshBefore: new Date(Date.now() + 3_600_000).toISOString() };
    },
    unsubscribe: () => {
      subscriptions.delete("sub_1");
    },
  });
  const runtime = createMcpHttpApp({
    serviceName: "Events Test",
    version: "1.0.0",
    publicBaseUrl: "http://127.0.0.1",
    createServer: createTestServer,
    auth: { mode: "none" },
    // A connector may wrap the handler, so advertising must not depend on its identity.
    ...(options.events !== false && { interceptRpc: (req, res) => handler(req, res) }),
  });
  const running = await serveMcpApp(runtime, {
    port: 0,
    registerSignals: false,
    cleanupIntervalMs: 0,
  });
  const url = `${running.url}/mcp`;
  const post = (method: string, version?: string, params: object = {}, name?: string) =>
    fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        ...(version && { "MCP-Protocol-Version": version }),
        ...(name && { "Mcp-Name": name }),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });

  try {
    await fn({
      url,
      subscriptions,
      post,
      rpc: async (...args) => (await (await post(...args)).json()) as Rpc,
    });
  } finally {
    await running.close();
  }
}

/** A host callback that verifies Standard Webhooks independently of the kit's signer. */
async function withReceiver(
  fn: (url: string, received: Array<{ id: string; subscription: string }>) => Promise<void>,
  answer?: { status: number; body: string },
) {
  const received: Array<{ id: string; subscription: string }> = [];
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(chunk as Buffer);
    const body = Buffer.concat(chunks);

    const id = String(req.headers["webhook-id"]);
    const timestamp = String(req.headers["webhook-timestamp"]);
    const expected = createHmac("sha256", Buffer.alloc(32, 7))
      .update(Buffer.concat([Buffer.from(`${id}.${timestamp}.`), body]))
      .digest("base64");
    const fresh = Math.abs(Date.now() / 1000 - Number(timestamp)) < 300;
    if (!fresh || req.headers["webhook-signature"] !== `v1,${expected}`) {
      res.writeHead(401).end();
      return;
    }

    received.push({ id, subscription: String(req.headers["x-mcp-subscription-id"]) });
    if (answer) {
      res.writeHead(answer.status).end(answer.body);
      return;
    }

    const message = JSON.parse(body.toString()) as { type?: string; challenge?: string };
    const reply = message.type === "verification" ? { challenge: message.challenge } : { ok: true };
    res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(reply));
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  try {
    await fn(`http://127.0.0.1:${(server.address() as AddressInfo).port}/callback`, received);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}

const subscribeParams = (url: string, secret = SECRET) => ({
  name: EVENT,
  arguments: { mailbox: "kate" },
  delivery: { mode: "webhook", url, secret },
  cursor: null,
});

const failWith = (error: Error) =>
  sendVerificationEcho("https://hook.test/cb", "sub_1", SECRET, {
    fetchImpl: () => Promise.reject(error),
  });
const reasonOf = (reason: string) => (error: unknown) =>
  error instanceof McpEventsRpcError && error.data?.reason === reason;

describe("MCP Events contract", () => {
  it("signs with the published Standard Webhooks test vector", () => {
    const headers = signWebhook({
      webhookId: "msg_p5jXN8AQM9LWM0D4loKWxJek",
      subscriptionId: "sub_1",
      secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
      body: '{"test": 2432232314}',
      timestampSec: 1_614_265_330,
    });

    assert.deepEqual(headers, {
      "Content-Type": "application/json",
      "Webhook-Id": "msg_p5jXN8AQM9LWM0D4loKWxJek",
      "Webhook-Timestamp": "1614265330",
      "Webhook-Signature": "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
      "X-MCP-Subscription-Id": "sub_1",
    });
  });

  for (const [host, version, mode] of [
    ["ChatGPT discovers", MCP_EVENTS_PROTOCOL_VERSION, { pin: MCP_EVENTS_PROTOCOL_VERSION }],
    ["Overseer initializes", "2025-11-25", "legacy"],
  ] as const) {
    it(`${host} on ${version}, uses tools and manages a verified subscription`, async () => {
      await withConnector(async ({ url, rpc, subscriptions }) => {
        const client = new Client(
          { name: "host", version: "1.0.0" },
          { versionNegotiation: { mode } },
        );
        await client.connect(new StreamableHTTPClientTransport(new URL(url)));

        assert.equal(client.getNegotiatedProtocolVersion(), version);
        assert.deepEqual(
          (await client.listTools()).tools.map(({ name }) => name),
          ["read_mail"],
        );
        assert.deepEqual((await client.callTool({ name: "read_mail" })).content, [
          { type: "text", text: "full message" },
        ]);

        await client.close();

        const negotiated = await (mode === "legacy"
          ? rpc("initialize", undefined, {
              protocolVersion: version,
              capabilities: {},
              clientInfo: { name: "host", version: "1.0.0" },
            })
          : rpc("server/discover", version));

        assert.deepEqual(negotiated.result?.capabilities.events, {});
        assert.ok(negotiated.result?.capabilities.tools);

        const list = await rpc("events/list", version);

        assert.equal(list.result?.events[0].name, EVENT);

        await withReceiver(async (callback, received) => {
          const params = subscribeParams(callback);
          for (let refresh = 0; refresh < 2; refresh += 1) {
            const { result } = await rpc("events/subscribe", version, params, EVENT);

            assert.equal(result?.resultType, "complete");
            assert.equal(result?.id, "sub_1");
            assert.ok(Date.parse(result?.refreshBefore) > Date.now());
            assert.equal(result?.cursor, null);
            assert.equal(result?.truncated, false);
          }

          assert.deepEqual(subscriptions.get("sub_1")?.arguments, { mailbox: "kate" });

          const body = JSON.stringify({
            eventId: "evt_1",
            name: EVENT,
            timestamp: new Date().toISOString(),
            data: { text: "héllo 🚀" },
            cursor: null,
          });
          const headers = signWebhook({
            webhookId: "evt_1",
            subscriptionId: "sub_1",
            secret: SECRET,
            body,
          });
          const delivery = await fetch(callback, { method: "POST", headers, body });

          assert.equal(delivery.status, 200);
          assert.equal(received.length, 3);
          assert.match(received[0]!.id, /^msg_verification_/);
          assert.notEqual(received[0]!.id, received[1]!.id);
          assert.deepEqual(received[2], { id: "evt_1", subscription: "sub_1" });

          const { delivery: destination, ...target } = params;
          const { result } = await rpc(
            "events/unsubscribe",
            version,
            { ...target, delivery: { mode: "webhook", url: destination.url } },
            EVENT,
          );

          assert.deepEqual(result, {});
          assert.equal(subscriptions.size, 0);
        });
      });
    });
  }

  it("rejects a mismatched event name and unusable secrets before contacting the callback", async () => {
    await withConnector(async ({ rpc }) => {
      await withReceiver(async (callback, received) => {
        const mismatch = await rpc(
          "events/subscribe",
          "2025-11-25",
          subscribeParams(callback),
          "wrong.event",
        );

        assert.equal(mismatch.error?.code, -32043);

        for (const secret of [
          "shh",
          Buffer.alloc(32, 7).toString("base64"),
          `whsec_${Buffer.alloc(16).toString("base64")}`,
          `whsec_${Buffer.alloc(65).toString("base64")}`,
          SECRET.replace(/=+$/, ""),
        ]) {
          const { error } = await rpc(
            "events/subscribe",
            "2025-11-25",
            subscribeParams(callback, secret),
          );

          assert.equal(error?.code, -32602, secret);
          assert.equal(error?.data?.reason, "invalid_secret");
        }

        assert.equal(received.length, 0);
      });
    });
  });

  it("reports why a callback failed verification and leaves it unsubscribed", async () => {
    await withConnector(async ({ rpc, subscriptions }) => {
      for (const [answer, reason] of [
        [{ status: 200, body: '{"challenge":"other"}' }, "challenge_failed"],
        [{ status: 200, body: "null" }, "challenge_failed"],
        [{ status: 302, body: "" }, "challenge_failed"],
        [{ status: 404, body: "" }, "http_4xx"],
        [{ status: 503, body: "" }, "http_5xx"],
      ] as const) {
        await withReceiver(async (callback) => {
          const { error } = await rpc("events/subscribe", "2025-11-25", subscribeParams(callback));

          assert.equal(error?.code, -32015);
          assert.equal(error?.data?.reason, reason);
        }, answer);
      }

      assert.equal(subscriptions.size, 0);
    });

    await assert.rejects(failWith(new DOMException("late", "TimeoutError")), reasonOf("timeout"));
    await assert.rejects(failWith(new TypeError("fetch failed")), reasonOf("connection_refused"));
  });

  it("leaves connectors without events unchanged", async () => {
    await withConnector(
      async ({ post, rpc }) => {
        const { result } = await rpc("initialize", undefined, {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "host", version: "1.0.0" },
        });

        assert.equal(result?.capabilities.events, undefined);

        const stateless = await post("tools/list", MCP_EVENTS_PROTOCOL_VERSION);

        assert.equal(stateless.status, 400);

        await stateless.body?.cancel();
      },
      { events: false },
    );
  });
});
