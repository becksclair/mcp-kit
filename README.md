# @heliasar/mcp-kit

Composable TypeScript building blocks for remote and local MCP servers on Node 24+ (`node:sqlite`, Express 5, `@modelcontextprotocol/server` v2).

Every module is opt-in—import only what your server needs, with zero native SQLite compilation (`node:sqlite`), zero ORM, and no framework lock-in.

## Subpath exports

| Import path                        | Purpose                                                                                                                                                                                                                                                             |
| ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@heliasar/mcp-kit`                | Re-exports all runtime modules below                                                                                                                                                                                                                                |
| `@heliasar/mcp-kit/http`           | Express 5 + stateless `NodeStreamableHTTPServerTransport`, host validation, security headers, concurrency cap, structured access logs, `/healthz`, `/logo.png`, `SIGINT`/`SIGTERM` drain                                                                            |
| `@heliasar/mcp-kit/auth`           | Embedded single-owner OAuth 2.1 (`OAuthGrantsStore` on `node:sqlite`, SHA-256 secret hashing, RFC 9700 replay revocation, RFC 8414/9728/7591/9207), external-issuer JWT verification (`jose`), static API keys, and strict `InvalidToken`-only verifier composition |
| `@heliasar/mcp-kit/headless-auth`  | Hardened loopback OAuth 2.1 + DCR + PKCE S256 minting and atomic `0o600` OAuth bundle writer                                                                                                                                                                        |
| `@heliasar/mcp-kit/widget`         | Stale entry-asset remapping (`currentEntryAssetFor`), dual `ui` / `openai/widget*` CSP metadata, and cross-origin static asset serving                                                                                                                              |
| `@heliasar/mcp-kit/events`         | `2026-07-28` MCP Events JSON-RPC handler (`server/discover`, `events/list`, `events/subscribe`, `events/unsubscribe`) and HMAC-SHA256 webhook verification echo                                                                                                     |
| `@heliasar/mcp-kit/oxlint-spacing` | Shared Oxlint JS plugin for semantic spacing (`spacing/guard-gap`, `spacing/assertion-gap`, `spacing/jsx-region-spacing`)                                                                                                                                           |

## Setup

Requires Node `>=24.15.0` (for `node:sqlite`) and Bun `>=1.2`.

In a consuming repository (use HTTPS + a pinned tag or commit SHA so GitHub Actions runners can install without SSH keys):

```json
{
  "dependencies": {
    "@heliasar/mcp-kit": "git+https://github.com/becksclair/mcp-kit.git#v0.1.2"
  }
}
```

For **Bun** consumers installing from Git, add `"trustedDependencies": ["@heliasar/mcp-kit"]` to `package.json` (and keep `typescript`, `@types/node`, and `@types/express` in `devDependencies`) so Bun runs `@heliasar/mcp-kit`'s `prepare` build script cleanly.

## Quickstart

### 1. Embedded single-owner OAuth 2.1 + static keys

Embedded OAuth supports only public clients using PKCE S256. At registration, omit `token_endpoint_auth_method` or set it to `"none"`, and omit `client_secret`. For confidential clients, use `sky-auth` with `mode: "external-jwt"`.

```ts
import { McpServer } from "@modelcontextprotocol/server";
import { createMcpHttpApp, serveMcpApp } from "@heliasar/mcp-kit/http";
import { z } from "zod";

const runtime = createMcpHttpApp({
  serviceName: "Example MCP",
  version: "0.1.0",
  publicBaseUrl: "http://127.0.0.1:8787",
  createServer: () => {
    const server = new McpServer({ name: "example", version: "0.1.0" });
    server.registerTool(
      "ping",
      { description: "Health ping", inputSchema: { text: z.string() } },
      async ({ text }) => ({ content: [{ type: "text", text }], structuredContent: { text } }),
    );
    return server;
  },
  auth: {
    mode: "embedded",
    dbPath: "./state/oauth.db",
    ownerToken: process.env.OWNER_TOKEN!,
    scopesSupported: ["example:read"],
  },
  staticKeys: "./state/static-keys.db",
});

const running = await serveMcpApp(runtime, { port: 8787 });
console.log(`Listening on ${running.url}`);
```

Expected check:

```bash
curl -s http://127.0.0.1:8787/healthz
# {"ok":true,"service":"Example MCP","version":"0.1.0"}

curl -s -i -X POST http://127.0.0.1:8787/mcp -H 'Content-Type: application/json' -d '{}'
# HTTP/1.1 401 Unauthorized
# WWW-Authenticate: Bearer error="invalid_token", ..., resource_metadata="http://127.0.0.1:8787/.well-known/oauth-protected-resource/mcp"
```

### 2. Pure stateless Resource Server (external JWT issuer)

Swap `auth` to `mode: "external-jwt"` when delegating OAuth to a shared issuer:

```ts
auth: {
  mode: "external-jwt",
  issuer: "https://auth.example.com",
  jwksUri: "https://auth.example.com/.well-known/jwks.json",
  requiredScopes: ["example:read"],
}
```

The server validates audience-bound JWTs and publishes the expected `iss` in RFC 9728 metadata by default. String issuers match exactly. `new URL("https://auth.example.com")` selects the bare origin shown above. If the issuer includes the root slash, pass `"https://auth.example.com/"` as a string. A URL with a path keeps its serialized path, including any trailing slash.

### 3. Shared Oxlint semantic-spacing plugin

Avoid duplicating `lint/semantic-spacing.mjs` in each repo—reference the package export in `.oxlintrc.json`:

```json
{
  "jsPlugins": ["@heliasar/mcp-kit/oxlint-spacing"],
  "rules": {
    "spacing/guard-gap": "error",
    "spacing/assertion-gap": "error",
    "spacing/jsx-region-spacing": "error"
  }
}
```

### 4. Serve a Vite widget from a connector

A host rendering `ui://` HTML resolves `/assets/…` against its own origin. Give Vite the connector's absolute public URL **including the mount path** so both the module and stylesheet load from the connector.

From the connector root, build the `@heliasar/mcp-ui-kit` button demo in a sibling checkout with Bun 1.4.5. React and Vite stay in that checkout.

```bash
(
  set -e
  git clone https://github.com/becksclair/mcp-ui-kit.git ../mcp-ui-kit
  cd ../mcp-ui-kit
  git checkout --detach 6bf7a5158dfc7c82de482947ce9038ba9b7b40e6
  bun install --frozen-lockfile --ignore-scripts
  bun run build --base http://127.0.0.1:8787/ui/
)
```

In a connector with `@heliasar/mcp-kit` and `@modelcontextprotocol/server` v2 installed, save this as `widget.mjs` in the root and run `node widget.mjs`.

```js
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createMcpHttpApp, serveMcpApp } from "@heliasar/mcp-kit/http";
import { buildWidgetMeta, serveWidgetAssets } from "@heliasar/mcp-kit/widget";
import { McpServer } from "@modelcontextprotocol/server";

const publicBaseUrl = "http://127.0.0.1:8787";
const build = resolve("../mcp-ui-kit/tests/dist-ui");
const assetDir = resolve(build, "assets");
const text = readFileSync(resolve(build, "index.html"), "utf8");
const uri = "ui://widget/button.html";
const mimeType = "text/html;profile=mcp-app";
const _meta = buildWidgetMeta({ publicBaseUrl });

const runtime = createMcpHttpApp({
  serviceName: "Button",
  version: "0.1.0",
  publicBaseUrl,
  auth: { mode: "none" }, // Loopback demo only
  configureApp(app) {
    app.use("/ui/assets", serveWidgetAssets({ assetDir, entryAssets: readdirSync(assetDir) }));
  },
  createServer() {
    const server = new McpServer({ name: "button", version: "0.1.0" });
    server.registerResource("button", uri, { mimeType, _meta }, () => ({
      contents: [{ uri, mimeType, text, _meta }],
    }));
    return server;
  },
});

await serveMcpApp(runtime, { port: 8787 });
```

Read the resource from another terminal. Both asset URLs should start with `http://127.0.0.1:8787/ui/assets/`. The CSP metadata uses just the origin.

```bash
curl -sS http://127.0.0.1:8787/mcp -H 'Accept: application/json, text/event-stream' \
  --json '{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"ui://widget/button.html"}}'
```

In a rendering host, Tab to **Show more** and press Enter. It should become **Show less** and keep focus.
