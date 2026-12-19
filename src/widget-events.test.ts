import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { McpServer } from "@modelcontextprotocol/server";
import {
  MCP_EVENTS_PROTOCOL_VERSION,
  WIDGET_MIME_TYPE,
  buildUiResource,
  buildWidgetMeta,
  createMcpEventsHandler,
  createMcpHttpApp,
  createWidgetHtmlLoader,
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

  it("matches the longest hash-split family across dashes in hashes", () => {
    const entries = [
      "assets/index-newhash999.js",
      "assets/index-admin-Ab12-Cd34.js",
      "assets/index-newhash999.css",
      "assets/settings-0123abcd.css",
    ];

    assert.equal(
      currentEntryAssetFor("/assets/index-admin-Old9-Xy87.js", entries),
      "assets/index-admin-Ab12-Cd34.js",
    );
    assert.equal(
      currentEntryAssetFor("/assets/index-admin-OLD12345.js", entries),
      "assets/index-admin-Ab12-Cd34.js",
    );
    assert.equal(
      currentEntryAssetFor("/assets/index-oldhash123.js", entries),
      "assets/index-newhash999.js",
    );
    assert.equal(
      currentEntryAssetFor("/assets/index-oldhash123.css", entries),
      "assets/index-newhash999.css",
    );
    assert.equal(
      currentEntryAssetFor("/assets/settings-oldhash1.css", entries),
      "assets/settings-0123abcd.css",
    );

    for (const requested of [
      "/assets/index-abc12.js",
      "/assets/index-abc123.woff2",
      "/assets/index-abc123.html",
      "/assets/index-abc123.mjs",
      "/assets/index-bad$hash.js",
      "/assets/index-abc123",
    ]) {
      assert.equal(currentEntryAssetFor(requested, entries), undefined, requested);
    }

    assert.equal(
      currentEntryAssetFor("/assets/index-admin-Old9-Xy87.js", ["assets/index-admin-Old9-Xy87.js"]),
      undefined,
    );
  });

  it("serves widget assets with scoped cache headers, dynamic entries, and traversal safety", async () => {
    const root = mkdtempSync(join(tmpdir(), "mcp-kit-widget-assets-"));
    const assetDir = join(root, "dist");
    const write = (relative: string, content: string) => {
      const target = join(assetDir, relative);
      mkdirSync(join(target, ".."), { recursive: true });
      writeFileSync(target, content);
    };

    write("assets/index-newhash999.js", "console.log('new');\n");
    write("assets/index-SecondHash.js", "console.log('second');\n");
    write("assets/index-admin-NewHash9.js", "console.log('admin-new');\n");
    write("assets/index-oldhash123.js", "console.log('old-on-disk');\n");
    write("assets/app.js", "console.log('unhashed');\n");
    write("assets/font-Ab12Cd34.woff2", "font-bytes");
    write("assets/file-abc12.js", "console.log('short-hash');\n");
    write("index-Ab12Cd34.html", "<html>hashed</html>");
    write("index.html", "<html>plain</html>");
    writeFileSync(join(root, "secret.js"), "outside-secret");

    let entryAssets: readonly string[] = [
      "assets/index-newhash999.js",
      "assets/index-admin-NewHash9.js",
    ];
    const runtime = createMcpHttpApp({
      serviceName: "Widget Assets Test",
      version: "0.1.0",
      publicBaseUrl: "http://127.0.0.1",
      createServer: () => new McpServer({ name: "w", version: "0.1.0" }),
      auth: { mode: "none" },
      configureApp: (app) => {
        app.use(
          "/ui",
          serveWidgetAssets({
            assetDir,
            entryAssets: () => entryAssets,
          }),
        );
      },
    });
    const running = await serveMcpApp(runtime, {
      port: 0,
      registerSignals: false,
      cleanupIntervalMs: 0,
    });

    try {
      const immutable = "public, max-age=31536000, immutable";
      const stale = await fetch(`${running.url}/ui/assets/index-missing123.js`);

      assert.equal(stale.status, 200);
      assert.equal(stale.headers.get("cache-control"), "no-cache");
      assert.equal(stale.headers.get("cross-origin-resource-policy"), "cross-origin");
      assert.equal(stale.headers.get("access-control-allow-origin"), "*");
      assert.equal(await stale.text(), "console.log('new');\n");

      const adminStale = await fetch(`${running.url}/ui/assets/index-admin-Old9-Xy87.js`);

      assert.equal(adminStale.status, 200);
      assert.equal(adminStale.headers.get("cache-control"), "no-cache");
      assert.equal(await adminStale.text(), "console.log('admin-new');\n");

      const existingStaleName = await fetch(`${running.url}/ui/assets/index-oldhash123.js`);

      assert.equal(existingStaleName.status, 200);
      assert.equal(await existingStaleName.text(), "console.log('old-on-disk');\n");
      assert.equal(existingStaleName.headers.get("cache-control"), immutable);

      for (const [path, expectedCache, expectedText] of [
        ["/ui/assets/index-newhash999.js", immutable, "console.log('new');\n"],
        ["/ui/assets/app.js", "no-cache", "console.log('unhashed');\n"],
        ["/ui/assets/font-Ab12Cd34.woff2", immutable, "font-bytes"],
        ["/ui/assets/file-abc12.js", "no-cache", "console.log('short-hash');\n"],
        ["/ui/index-Ab12Cd34.html", "no-cache", "<html>hashed</html>"],
        ["/ui/index.html", "no-cache", "<html>plain</html>"],
      ] as const) {
        const response = await fetch(`${running.url}${path}`);

        assert.equal(response.status, 200, path);
        assert.equal(response.headers.get("cache-control"), expectedCache, path);
        assert.equal(response.headers.get("cross-origin-resource-policy"), "cross-origin", path);
        assert.equal(response.headers.get("access-control-allow-origin"), "*", path);
        assert.equal(await response.text(), expectedText, path);
      }

      entryAssets = ["assets/index-SecondHash.js"];
      const rotated = await fetch(`${running.url}/ui/assets/index-missing123.js`);

      assert.equal(rotated.status, 200);
      assert.equal(await rotated.text(), "console.log('second');\n");

      const missing = await fetch(`${running.url}/ui/assets/totally-missing.js`);

      assert.equal(missing.status, 404);
      assert.equal(missing.headers.get("cross-origin-resource-policy"), "cross-origin");
      assert.equal(missing.headers.get("access-control-allow-origin"), "*");

      symlinkSync(join(root, "secret.js"), join(assetDir, "escape-link.js"));
      const escapeRes = await fetch(`${running.url}/ui/escape-link.js`);
      const escapeText = await escapeRes.text();

      assert.equal(escapeRes.status, 404);
      assert.ok(!escapeText.includes("outside-secret"));

      symlinkSync(join(root, "secret.js"), join(assetDir, "assets", "bad-NEW12345.js"));
      entryAssets = ["assets/bad-NEW12345.js"];
      const remappedEscapeRes = await fetch(`${running.url}/ui/assets/bad-OLD12345.js`);
      const remappedEscapeText = await remappedEscapeRes.text();

      assert.equal(remappedEscapeRes.status, 404);
      assert.ok(!remappedEscapeText.includes("outside-secret"));

      for (const traversalPath of ["/ui/assets/..%2f..%2fsecret.js", "/ui/..%2fsecret.js"]) {
        const response = await fetch(`${running.url}${traversalPath}`);
        const text = await response.text();

        assert.notEqual(response.status, 200, traversalPath);
        assert.ok(!text.includes("outside-secret"), traversalPath);
      }
    } finally {
      await running.close();
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("loads widget HTML with optional caching and transforms", () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-kit-widget-html-"));

    try {
      const filePath = join(dir, "widget.html");
      writeFileSync(filePath, "<p>héllo 🚀 one</p>", "utf8");

      let transforms = 0;
      const cached = createWidgetHtmlLoader({
        filePath,
        transform: (html) => {
          transforms += 1;
          return `wrapped:${html}`;
        },
      });

      assert.equal(cached(), "wrapped:<p>héllo 🚀 one</p>");

      writeFileSync(filePath, "<p>two</p>", "utf8");

      assert.equal(cached(), "wrapped:<p>héllo 🚀 one</p>");
      assert.equal(transforms, 1);

      const live = createWidgetHtmlLoader({
        filePath,
        liveReload: true,
        transform: (html) => html.toUpperCase(),
      });

      assert.equal(live(), "<P>TWO</P>");

      writeFileSync(filePath, "<p>three</p>", "utf8");

      assert.equal(live(), "<P>THREE</P>");

      const missingPath = join(dir, "later.html");
      const retrying = createWidgetHtmlLoader({ filePath: missingPath });

      assert.throws(() => retrying());

      writeFileSync(missingPath, "<p>now</p>", "utf8");

      assert.equal(retrying(), "<p>now</p>");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("builds ui:// resources with the widget MIME type and optional metadata", () => {
    assert.equal(WIDGET_MIME_TYPE, "text/html;profile=mcp-app");

    const plain = buildUiResource({ uri: "ui://widget/button.html", html: "<button>Go</button>" });

    assert.deepEqual(plain, {
      uri: "ui://widget/button.html",
      mimeType: "text/html;profile=mcp-app",
      text: "<button>Go</button>",
    });
    assert.equal("_meta" in plain, false);

    const meta = { ui: { domain: "https://vault.heliasar.test" } };
    const withMeta = buildUiResource({
      uri: "ui://widget/button.html",
      html: "<button>Go</button>",
      mimeType: "text/html",
      meta,
    });

    assert.deepEqual(withMeta, {
      uri: "ui://widget/button.html",
      mimeType: "text/html",
      text: "<button>Go</button>",
      _meta: meta,
    });
    assert.equal(Reflect.get(withMeta, "_meta"), meta);

    for (const uri of ["https://example.test/widget.html", "ui:/widget.html", "", "resource://x"]) {
      assert.throws(() => buildUiResource({ uri, html: "" }), Error, uri);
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
