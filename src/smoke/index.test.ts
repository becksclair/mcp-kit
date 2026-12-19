import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { createServer } from "node:http";
import { once } from "node:events";
import { test } from "node:test";
import type { TestContext } from "node:test";
import { assertOAuthDiscoveryAndAuth } from "../conformance/index.js";
import { runConnectorSmoke } from "./index.js";

async function fixture(t: TestContext) {
  const calls: string[] = [];
  const state = {
    issuer: "",
    baseUrl: "",
    readOnly: true,
    destructive: false,
    privateStatus: 404,
    challenge: true,
    validIcon: true,
    csp: true,
    oversize: false,
    widgetHtml: '<script src="/app.js"></script>',
  };
  const server = createServer((req, res) => {
    const { baseUrl } = state;
    const path = req.url!;
    calls.push(path);
    function json(data: unknown) {
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify(data));
    }
    if (path !== "/mcp") assert.equal(req.headers.authorization, undefined);
    switch (path) {
      case "/.well-known/oauth-protected-resource/mcp":
        return json({ resource: baseUrl + "/mcp", authorization_servers: [baseUrl + "/tenant"] });
      case "/.well-known/oauth-authorization-server/tenant":
        return json({
          issuer: state.issuer,
          authorization_endpoint: baseUrl + "/authorize",
          token_endpoint: baseUrl + "/token",
        });
      case "/healthz":
        res.writeHead(state.privateStatus).end();
        return;
      case "/icon":
        res.end(Buffer.from(state.validIcon ? "89504e470d0a1a0a" : "dead", "hex"));
        return;
      case "/app.js":
        res.end("loaded");
        return;
      case "/style.css":
        res.setHeader("Content-Type", "text/css");
        res.end('body { background: url("/bg.png"); }');
        return;
      case "/bg.png":
        res.end(Buffer.from("89504e470d0a1a0a", "hex"));
        return;
      case "/mcp":
        if (!req.headers.authorization) {
          if (state.challenge)
            res.setHeader(
              "WWW-Authenticate",
              `Bearer resource_metadata="${baseUrl}/.well-known/oauth-protected-resource/mcp"`,
            );
          res.writeHead(401).end();
          return;
        }

        break;
      default:
        res.writeHead(404).end();
        return;
    }

    assert.equal(req.headers.authorization, "Bearer test");

    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      const { id, method, params } = JSON.parse(body);
      calls.push(method);
      const reply = (result: unknown) => json({ id, jsonrpc: "2.0", result });
      if (method !== "initialize") {
        assert.equal(req.headers["mcp-protocol-version"], "2025-11-25");
      }
      switch (method) {
        case "initialize":
          return reply({ protocolVersion: params.protocolVersion });
        case "notifications/initialized":
          res.writeHead(202).end();
          return;
        case "tools/list":
          return reply({
            tools: [
              {
                name: "fetch",
                description: state.oversize ? "界".repeat(10001) : "",
                annotations: { readOnlyHint: state.readOnly, destructiveHint: state.destructive },
              },
            ],
          });
        case "tools/call":
          assert.deepEqual(params, { name: "fetch", arguments: { id: 1 } });

          return reply({ content: [] });
        case "resources/read":
          return reply({
            contents: [
              {
                uri: params.uri,
                text: state.widgetHtml,
                _meta: { ui: { csp: { resourceDomains: state.csp ? [baseUrl] : [] } } },
              },
            ],
          });
        default:
          assert.fail(method);
      }
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.close();
    server.closeAllConnections();
  });
  const address = server.address();

  assert(address && typeof address !== "string");

  state.baseUrl = "http://127.0.0.1:" + address.port;
  state.issuer = state.baseUrl + "/tenant";
  const options = {
    baseUrl: state.baseUrl,
    checkAuthServer: true,
    iconPaths: ["/icon"],
    bearerToken: "test",
    readTool: "fetch",
    readArgs: { id: 1 },
    widgetUri: "ui://app",
  };
  return { options, calls, state };
}

test("smoke CLI uses environment token and parses read arguments, paths and widget URI", async (t) => {
  const { options, calls } = await fixture(t);
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [
      "bin/smoke-connector.mjs",
      "--base-url",
      options.baseUrl,
      "--mcp-path",
      "/mcp",
      "--private-paths",
      "/healthz",
      "--icon-paths",
      "/icon",
      "--read-tool",
      "fetch",
      "--read-args-json",
      '{"id":1}',
      "--widget-uri",
      options.widgetUri,
      "--check-auth-server",
    ],
    { env: { ...process.env, SMOKE_BEARER_TOKEN: "test" } },
  );

  assert.match(stdout, /Connector smoke passed/);
  assert(calls.includes("tools/call") && calls.includes("/app.js"));
});

test("smoke exercises discovery, private paths, PNG, session, read tool and CSP-bound assets", async (t) => {
  const { options, calls } = await fixture(t);
  await runConnectorSmoke(options);

  assert.deepEqual(
    calls.filter((call) => !call.startsWith("/")),
    ["initialize", "notifications/initialized", "tools/list", "tools/call", "resources/read"],
  );
  assert(calls.includes("/app.js"));

  const auth = {
    endpoint: options.baseUrl + "/mcp",
    readOnlyToken: "read",
    readWriteToken: "write",
    probe: async (token: string, operation: string) =>
      new Response(null, { status: token === "read" && operation === "write" ? 403 : 200 }),
  };
  await assertOAuthDiscoveryAndAuth(auth);

  await assert.rejects(assertOAuthDiscoveryAndAuth({ ...auth, probe: async () => new Response() }));
});

test("smoke refuses missing or unsafe tools and oversized lists before calling", async (t) => {
  const { options, calls, state } = await fixture(t);

  await assert.rejects(runConnectorSmoke({ ...options, readTool: "missing" }), /Refusing/);

  state.readOnly = false;

  await assert.rejects(runConnectorSmoke(options), /Refusing/);

  state.readOnly = true;
  state.destructive = true;

  await assert.rejects(runConnectorSmoke(options), /Refusing/);

  state.oversize = true;

  await assert.rejects(runConnectorSmoke(options), /30 KB/);
  assert(!calls.includes("tools/call"));
});

test("rejects broken discovery, public private paths, fake PNG and disallowed widget assets", async (t) => {
  const { options, state, calls } = await fixture(t);
  await runConnectorSmoke({ baseUrl: options.baseUrl });

  assert(!calls.includes("initialize"));
  await assert.rejects(runConnectorSmoke({ ...options, mcpPath: "//example.org" }), /same-origin/);

  state.csp = false;

  await assert.rejects(runConnectorSmoke(options), /CSP/);
  assert(!calls.includes("/app.js"));

  state.csp = true;
  state.widgetHtml =
    '<link rel=stylesheet href=/style.css><img srcset="/bg.png 1x, https://evil.example/x.png 2x">';

  await assert.rejects(runConnectorSmoke(options), /CSP/);

  state.widgetHtml = "<style>body{background:url(https://evil.example/bg.png)}</style>";

  await assert.rejects(runConnectorSmoke(options), /CSP/);

  state.widgetHtml = '<iframe src="https://evil.example/frame"></iframe>';

  await assert.rejects(runConnectorSmoke(options), /CSP/);

  state.widgetHtml = "<link rel=stylesheet href=/style.css>";
  await runConnectorSmoke(options);

  assert(calls.includes("/style.css") && calls.includes("/bg.png"));

  state.widgetHtml = '<script src="/app.js"></script>';

  state.validIcon = false;

  await assert.rejects(runConnectorSmoke(options), /PNG/);

  state.privateStatus = 200;

  await assert.rejects(runConnectorSmoke(options), /healthz/);

  state.issuer = "wrong";

  await assert.rejects(runConnectorSmoke(options), /wrong/);

  state.challenge = false;

  await assert.rejects(runConnectorSmoke(options), /Bearer/);
});
