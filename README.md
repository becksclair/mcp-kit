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

```bash
bun install --frozen-lockfile
bun run verify
```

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

## Development commands

- `bun run fmt` — autofix spacing/lint rules and format with `oxfmt`
- `bun run verify` — run formatting check, `oxlint`, `tsc --noEmit`, production build (`dist/`), and all tests
