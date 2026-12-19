import assert from "node:assert/strict";
import { McpSession } from "./client.js";

export interface SmokeOptions {
  baseUrl: string;
  mcpPath?: string;
  privatePaths?: readonly string[];
  iconPaths?: readonly string[];
  readTool?: string;
  readArgs?: Record<string, unknown>;
  widgetUri?: string;
  bearerToken?: string;
  checkAuthServer?: boolean;
}

function local(base: string, path: string) {
  const url = new URL(path, base);

  assert.equal(url.origin, new URL(base).origin, "Expected same-origin path");

  return url;
}

function request(url: URL, init: RequestInit = {}) {
  return fetch(url, { ...init, redirect: "error", signal: AbortSignal.timeout(15000) });
}

async function get(url: URL) {
  const response = await request(url);

  assert.equal(response.status, 200, `Expected 200 for ${url.pathname}`);

  return response;
}

function oauthUrl(value: unknown) {
  assert(typeof value === "string", "Missing OAuth endpoint");

  const url = new URL(value);

  assert(
    url.protocol === "https:" ||
      (url.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname)),
    "Expected secure OAuth endpoint",
  );

  return url;
}

export async function checkDiscovery(endpoint: URL, checkAuthServer: boolean) {
  const challenge = await request(endpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", method: "tools/list", id: 1 }),
  });

  await challenge.body?.cancel();

  assert.equal(challenge.status, 401);

  const header = challenge.headers.get("www-authenticate") ?? "";

  assert.match(header, /\bBearer\s/i);

  const metadata = /\bresource_metadata\s*=\s*"([^"]+)"/i.exec(header)?.[1];

  assert(metadata, "Missing resource_metadata challenge");

  const resource = (await (await get(local(endpoint.href, metadata))).json()) as {
    resource: string;
    authorization_servers: string[];
  };

  assert.equal(resource.resource, endpoint.href);
  assert(
    Array.isArray(resource.authorization_servers) && resource.authorization_servers.length,
    "Missing authorization_servers",
  );

  const issuer = oauthUrl(resource.authorization_servers[0]);
  if (!checkAuthServer) return;

  const discovery = new URL(
    "/.well-known/oauth-authorization-server" + (issuer.pathname === "/" ? "" : issuer.pathname),
    issuer,
  );
  const server = (await (await get(discovery)).json()) as Record<string, string>;

  assert.equal(server.issuer, resource.authorization_servers[0]);

  oauthUrl(server.authorization_endpoint);
  oauthUrl(server.token_endpoint);
}

export function assertListBudget(result: unknown) {
  assert(Buffer.byteLength(JSON.stringify(result)) < 30000, "tools/list must be under 30 KB");
}

interface WidgetContent {
  uri: string;
  text: string;
  _meta?: {
    ui?: { csp?: { resourceDomains?: string[] } };
    "openai/widgetCSP"?: { resource_domains?: string[] };
  };
}
async function checkWidget(session: McpSession, uri: string, base: string) {
  const result = await session.request("resources/read", { uri });
  const widget = (result.contents as WidgetContent[]).find((item) => item.uri === uri);

  assert(widget?.text, "Missing widget HTML");

  const domains =
    widget._meta?.ui?.csp?.resourceDomains ?? widget._meta?.["openai/widgetCSP"]?.resource_domains;

  assert(Array.isArray(domains), "Missing widget CSP");

  const assets = widget.text.matchAll(
    /<(?:script|link|img)\b[^>]*?\s(?:src|href)\s*=\s*["']([^"']+)["']/gi,
  );
  for (const [, path] of assets) {
    if (path!.startsWith("data:")) continue;

    const url = local(base, path!);

    assert(domains.includes(url.origin), "Widget asset outside CSP");
    assert((await (await get(url)).arrayBuffer()).byteLength, "Empty asset");
  }
}

export async function runConnectorSmoke(options: SmokeOptions): Promise<void> {
  const { baseUrl, bearerToken, readTool, widgetUri } = options;
  const endpoint = local(baseUrl, options.mcpPath ?? "/mcp");
  if (bearerToken) oauthUrl(endpoint.href);
  await checkDiscovery(endpoint, options.checkAuthServer ?? false);
  for (const path of options.privatePaths ?? ["/healthz"]) {
    const response = await request(local(baseUrl, path));

    await response.body?.cancel();

    assert.equal(response.status, 404, path);
  }
  for (const path of options.iconPaths ?? []) {
    const bytes = Buffer.from(await (await get(local(baseUrl, path))).arrayBuffer());

    assert.equal(bytes.subarray(0, 8).toString("hex"), "89504e470d0a1a0a", "Expected PNG");
  }
  if (!bearerToken) {
    assert(!readTool && !widgetUri, "Authenticated checks require a bearer token");

    return;
  }

  const session = new McpSession(endpoint, () => bearerToken, 15000);
  try {
    const list = await session.request("tools/list");
    assertListBudget(list);

    assert(Array.isArray(list.tools) && list.tools.length, "Missing tools");

    if (readTool) {
      const matches = list.tools.filter((tool) => tool.name === readTool);
      const hints = matches[0]?.annotations;

      assert(
        matches.length === 1 && hints?.readOnlyHint === true && hints.destructiveHint === false,
        "Refusing tool without explicit read-only, non-destructive annotations",
      );

      const result = await session.request("tools/call", {
        name: readTool,
        arguments: options.readArgs ?? {},
      });

      assert(!result.isError, "Read tool failed");
    }
    if (widgetUri) await checkWidget(session, widgetUri, baseUrl);
  } finally {
    await session.close();
  }
}
