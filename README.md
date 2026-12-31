# @heliasar/mcp-kit

Composable TypeScript building blocks for remote and local MCP servers on Node 24+ (`node:sqlite`, Express 5, `@modelcontextprotocol/server` v2).

Every module is opt-in—import only what your server needs, with zero native SQLite compilation (`node:sqlite`), zero ORM, and no framework lock-in.

## Subpath exports

| Import path                        | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@heliasar/mcp-kit`                | Re-exports all runtime modules below                                                                                                                                                                                                                                                                                                                                                                                   |
| `@heliasar/mcp-kit/http`           | Express 5 + stateless `NodeStreamableHTTPServerTransport`, host validation, security headers, concurrency cap, structured access logs, `/healthz`, `/logo.png`, `SIGINT`/`SIGTERM` drain                                                                                                                                                                                                                               |
| `@heliasar/mcp-kit/auth`           | Embedded single-owner OAuth 2.1 (`OAuthGrantsStore` on `node:sqlite`, SHA-256 secret hashing, RFC 9700 replay revocation, RFC 8414/9728/7591/9207), external-issuer JWT verification (`jose`), static API keys, and strict `InvalidToken`-only verifier composition                                                                                                                                                    |
| `@heliasar/mcp-kit/headless-auth`  | Hardened loopback OAuth 2.1 + DCR + PKCE S256 minting and atomic `0o600` OAuth bundle writer                                                                                                                                                                                                                                                                                                                           |
| `@heliasar/mcp-kit/widget`         | Stale entry-asset remapping (`currentEntryAssetFor`), dual `ui` / `openai/widget*` CSP metadata, and cross-origin static asset serving                                                                                                                                                                                                                                                                                 |
| `@heliasar/mcp-kit/events`         | MCP Events handler for hosts that discover on `2026-07-28` or negotiate with `initialize`, Standard Webhooks signing (`signWebhook`) and callback verification (`sendVerificationEcho`). See [section 9](#9-wake-agents-with-mcp-events).                                                                                                                                                                              |
| `@heliasar/mcp-kit/oxlint-spacing` | Shared Oxlint JS plugin for semantic spacing (`spacing/guard-gap`, `spacing/assertion-gap`, `spacing/jsx-region-spacing`)                                                                                                                                                                                                                                                                                              |
| `@heliasar/mcp-kit/dev-host`       | Development only, Bun only: loopback MCP host (`startDevHost`) and connector dev runner (`runDev`, `startDevRunner`) that sign per-call JWTs from an ephemeral Ed25519 JWKS, preview `ui://` widgets in MCP Apps and `window.openai` dialects, watch widgets, and tear down child processes cleanly. Shipped as source; not re-exported from the root. See [section 5](#5-preview-widgets-with-the-loopback-dev-host). |
| `@heliasar/mcp-kit/dev-jwks`       | Development/test only (Node and Bun, plain ESM, no build step): ephemeral Ed25519 signing key (`createSigningKey`) and loopback `/keys` JWKS server (`startJwksServer`) for connector integration tests. Not re-exported from the root.                                                                                                                                                                                |
| `@heliasar/mcp-kit/plugin`         | Development only, Bun only: schema-validating, symlink-rejecting, byte-verified `.tar.gz` plugin packer (`packPlugin`) with optional extensions-stripped archive output. Shipped as source; not re-exported from the root. See [section 6](#6-pack-and-verify-plugin-archives).                                                                                                                                        |
| `@heliasar/mcp-kit/marketplace`    | Bun publisher and bundle preparation.                                                                                                                                                                                                                                                                                                                                                                                  |
| `@heliasar/mcp-kit/conformance`    | Runner-independent assertions for connector integration tests.                                                                                                                                                                                                                                                                                                                                                         |
| `@heliasar/mcp-kit/smoke`          | Node post-deploy checks.                                                                                                                                                                                                                                                                                                                                                                                               |

## Setup

Requires Node `>=24.15.0` (for `node:sqlite`) and Bun `>=1.2`.

In a consuming repository (use HTTPS + a pinned tag or commit SHA so GitHub Actions runners can install without SSH keys):

```json
{
  "dependencies": {
    "@heliasar/mcp-kit": "git+https://github.com/becksclair/mcp-kit.git#v0.2.0"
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

Optional verifier guards: `expectedSubject` requires an exact `sub` claim, `requireKid` requires a non-empty `kid` header (defaults to true for remote JWKS), and `withExpectedSubject(verifier, subject)` wraps any verifier with the same check. JWKS/network failures reject with `AuthUnavailableError`, which `/mcp` answers as `503 temporarily_unavailable` with `Retry-After: 5`; `composeTokenVerifiers` never falls back on it. For local development, `resolveDevJwtAuth` reads `MCP_DEV_JWKS_URL` (or a custom `envVar`) and returns a validated `mode: "external-jwt"` config only for exact loopback `http://127.0.0.1:<port>` / `http://[::1]:<port>` origins and numeric loopback JWKS URLs.

Additional HTTP options on `createMcpHttpApp`: `sameOrigin` (optionally `{ excludePaths }`) requires the exact public `Origin` and answers `403 forbidden_origin` otherwise; `healthCheck` replaces the `/healthz` body/status while keeping `Cache-Control: no-store`; `requestTimeoutMs` answers `504 request_timeout` if a response has not started. Request logs include `clientLabel` (`"openai"`, `"grok"`, or `"other"`) and `503 server_busy` responses set `Retry-After: 1`.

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

`serveWidgetAssets` also accepts a `() => readonly string[]` getter for `entryAssets`, only remaps stale entry paths that do not exist as regular files inside `assetDir`, and sets `immutable` only for hashed non-HTML assets (`no-cache` for HTML and unhashed files). The widget module also exports `WIDGET_MIME_TYPE` (`text/html;profile=mcp-app`), `buildUiResource({ uri, html, meta?, mimeType? })` for `ui://` resources, and `createWidgetHtmlLoader({ filePath, liveReload?, transform? })` for cached or live-reloading widget HTML.

Read the resource from another terminal. Both asset URLs should start with `http://127.0.0.1:8787/ui/assets/`. The CSP metadata uses just the origin.

```bash
curl -sS http://127.0.0.1:8787/mcp -H 'Accept: application/json, text/event-stream' \
  --json '{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"ui://widget/button.html"}}'
```

In a rendering host, Tab to **Show more** and press Enter. It should become **Show less** and keep focus.

### 5. Preview widgets with the loopback dev host

`@heliasar/mcp-kit/dev-host` runs a local MCP host in your browser. It calls your connector over Streamable HTTP and signs every request with a fresh JWT, so the connector runs its real verifier instead of a bypass. It renders `ui://` resources in a sandbox on a second loopback origin with the declared CSP applied.

It is Bun-only development tooling, shipped as TypeScript source. It works from a tag or commit pin installed with `bun install --frozen-lockfile --ignore-scripts`, without `dist` or `prepare`. Production code never imports it, and the package root does not re-export it. Add the kit and the two optional peers as development dependencies:

```json
{
  "devDependencies": {
    "@heliasar/mcp-kit": "github:becksclair/mcp-kit#v0.2.0",
    "@modelcontextprotocol/ext-apps": "2.0.4",
    "@modelcontextprotocol/client": "2.4.0",
    "@types/bun": "1.4.5"
  }
}
```

Consumers that install only the kit for production get neither peer. If a peer is missing, `startDevHost` rejects with "dev host page failed to build" and names the unresolved import.

Your `tsc` type-checks the dev host source with your own settings, so include Bun's types next to Node's. The source passes `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes` and `verbatimModuleSyntax`, with `bundler` or `nodenext` resolution:

```json
{
  "compilerOptions": {
    "types": ["node", "bun"]
  }
}
```

Start the host before the connector. Hand the connector `host.jwksUrl`, then point the host at the MCP URL the connector prints. Save this as `dev-host.ts`, replace the `connector` command, and run `bun dev-host.ts`:

```ts
import { watch } from "node:fs";
import { startDevHost } from "@heliasar/mcp-kit/dev-host";

const connector = ["./target/debug/my-connector"]; // Prints its MCP URL on the first stdout line

const host = await startDevHost({
  issuer: "https://issuer.example.test", // The exact `iss` your connector expects
  subject: "dev-user", // The exact `sub`
  scopes: ["read", "write"], // All start checked; uncheck one in the page to test a refusal
  scenarios: [
    { id: "sample", label: "Sample", tool: "example", args: { query: "hello" } },
    { id: "empty", uri: "ui://example/widget.html", result: { structuredContent: { items: [] } } },
  ],
  requestTimeoutMs: 120_000, // Optional; the default. Raise it for tools that wait longer
});

const child = Bun.spawn(connector, {
  env: { ...process.env, MCP_DEV_JWKS_URL: host.jwksUrl }, // http://127.0.0.1:<port>/keys
  stdout: "pipe",
  stderr: "inherit",
});
const stdout = child.stdout.pipeThrough(new TextDecoderStream()).getReader();
let output = "";
while (!output.includes("\n")) {
  const { value, done } = await stdout.read();
  if (done) throw new Error("connector exited before printing its MCP URL");
  output += value;
}
const mcpUrl = output.slice(0, output.indexOf("\n")).trim();
// Keep draining stdout so a chatty connector never blocks on a full pipe.
void (async () => {
  for (let next = await stdout.read(); !next.done; next = await stdout.read())
    process.stdout.write(next.value);
})();

try {
  await host.connect(mcpUrl); // Used byte for byte as each token's `aud`
  console.log(`Dev host: ${host.url}`);

  // After a widget rebuild, open pages re-read the resource and replay the last result.
  // No tool runs again.
  watch("./widget/dist", { recursive: true }, () => host.reload());
  await child.exited;
} finally {
  child.kill();
  await host.close();
}
```

To try it from this repository, run `bun test/fixtures/dev-host/dev.ts`. It starts a synthetic connector built on `createMcpHttpApp` with `mode: "external-jwt"`.

Each call is signed with `alg` `EdDSA` and the JWKS `kid`. It carries `iss` and `sub` from the options, `aud` set to the `connect()` URL, a 60-second `exp`, a fresh `jti`, and a space-separated `scope` built from the scopes checked in the page. Each scope selection gets its own MCP session. A refused call shows the HTTP status, the `WWW-Authenticate` error and the scope that was sent. The host binds only `127.0.0.1` and reads no environment variables. It accepts only `http` loopback connector URLs. It rejects requests with a foreign `Origin`, cross-site fetch metadata or an unexpected `Host` header, and tokens never reach the browser. If the connector restarts on a new port, call `host.connect(newUrl)` again; open pages remount without calling a tool.

Each MCP request waits up to `requestTimeoutMs`, 120 seconds by default, so tools that block on delivery for 45 seconds or more complete normally. Set it above the longest wait any of your tools allows. The host never retries a request. A call that runs past the limit fails with HTTP 504 and a message that says it timed out, because the connector may still complete it; check the connector's state before you run it again, or a send can happen twice.

Remounts and **Replay result** use the latest result the widget rendered: a successful call the widget makes to a tool that declares the same `ui://` resource replaces the scenario's result. Real hosts re-deliver the original tool output when they re-render a widget and expect widgets to persist their own state; the dev host replays the latest result so an edit keeps you on the state you were looking at. Re-select the scenario to run it again from the host.

Deep links:

| Query                                                            | Effect                                                              |
| ---------------------------------------------------------------- | ------------------------------------------------------------------- |
| `?scenario=<id>`                                                 | Runs a scenario: a saved tool call, or a canned result with no call |
| `?tool=<name>`                                                   | Opens the tool form without calling the tool                        |
| `theme=light\|dark`, `width=480`, `mode=inline\|fullscreen\|pip` | Host context the widget receives                                    |
| `dialect=apps\|openai`                                           | MCP Apps `ui/*` bridge, or the `window.openai` shim                 |

In the `openai` dialect, `window.openai` exists before any widget script runs. Tool data arrives through its globals and `openai:set_globals`, never through `ui/notifications/tool-result`. The MCP Apps handshake still works, so a widget that sends `ui/initialize` and size changes is not double-fed. The bridge log labels each entry `apps`, `openai`, `mcp` or `sandbox`.

For automation, wait until `html[data-harness-state]` leaves `loading`. It ends at `ready` or `error`, and the error text is in `#harness-error`. CSP violations and uncaught widget errors set `error`, even after `ready`. The widget renders inside `#stage`, two frames deep:

```ts
await page.goto(`${host.url}?scenario=sample&dialect=openai`);
await page.waitForFunction(() => document.documentElement.dataset.harnessState !== "loading");
const widget = page.frameLocator("#stage iframe").frameLocator("iframe");
```

The dev host adapts the sandbox proxy, transport and page structure of the MIT-licensed [DevSpace widget host](https://github.com/becksclair/devspace) (see `src/dev-host/LICENSE.devspace`).

#### Dev runner (`runDev` / `startDevRunner`)

For connector `scripts/dev.ts` scripts, `runDev` wraps `startDevHost` with the full local runner lifecycle: running build commands with output on stderr, starting the connector binary with a caller-supplied isolated environment (no inherited `process.env` secrets; `MCP_DEV_JWKS_URL` is added automatically), waiting up to 15 seconds for the connector's ready address (last word of the first stdout line by default, or a custom `parseAddress` callback), running an optional `afterStart` fixture step, connecting the dev host, optionally watching a widget directory with debounced rebuilds that keep the last good bundle on failure, printing only the deep link on stdout, opening the browser unless `open: false`, and shutting everything down in reverse order once (`SIGTERM`, then `SIGKILL` after 5 seconds) on `SIGINT`, `SIGTERM`, `SIGHUP`, server exit, or error.

```ts
import { resolve } from "node:path";
import { runDev } from "@heliasar/mcp-kit/dev-host";

await runDev({
  issuer: "https://issuer.example.test",
  subject: "owner",
  scopes: ["example.read"],
  builds: [
    ["bun", "run", "build"],
    ["cargo", "build", "--locked"],
  ],
  server: (ctx) => {
    const dir = setupFixture();
    ctx.defer(() => cleanupFixture(dir));
    return {
      command: [resolve("target/debug/my-connector"), "dev"],
      cwd: dir,
      env: { PATH: process.env.PATH },
    };
  },
  widget: { dir: "./widget", build: ["bun", "run", "build"] },
  query: { scenario: "main" },
  open: !process.argv.includes("--no-open"),
});
```

Use `startDevRunner` when calling the runner programmatically (for example in tests) without installing process signal handlers or calling `process.exit`.

#### Ephemeral JWKS for integration tests (`@heliasar/mcp-kit/dev-jwks`)

Integration tests running under `node --test` (even after `bun install --frozen-lockfile --ignore-scripts`) can import `startJwksServer` or `createSigningKey` from `@heliasar/mcp-kit/dev-jwks` without starting the dev host or installing optional Bun peers:

```ts
import { startJwksServer } from "@heliasar/mcp-kit/dev-jwks";

const jwks = await startJwksServer({
  issuer: "https://issuer.example.test",
  subject: "owner",
  ttlSeconds: 300,
});
t.after(() => jwks.close());

const bearer = jwks.sign(mcpUrl, "example.read");
const badAudience = jwks.sign(mcpUrl, "example.read", { aud: "http://127.0.0.1:1/other" });
```

### 6. Pack and verify plugin archives

`@heliasar/mcp-kit/plugin` is Bun-only development tooling shipped as TypeScript source. `packPlugin` validates the shared `agent-plugins.org` manifest, MCP server config, icon, and `skills/<name>/SKILL.md` YAML frontmatter rules, rejects symlinks and unlisted worktree files, writes the `.tar.gz` archive, and reads it back to verify every entry name and byte:

```js
import { packPlugin } from "@heliasar/mcp-kit/plugin";

const { outputs } = await packPlugin({
  serverName: "example",
  expectedUrl: "https://example.test/mcp",
  skills: ["first-skill", "second-skill"],
  icon: "assets/icon.png",
  extraFiles: [
    "skills/first-skill/references/guide.md",
    {
      from: "node_modules/@heliasar/mcp-ui-kit/THIRD-PARTY-NOTICES.txt",
      to: "THIRD-PARTY-NOTICES.txt",
    },
  ],
  output: "target/example.tar.gz",
  strippedExtensionsOutput: "target/example-stripped.tar.gz",
});

for (const output of outputs) console.log(output);
```

Pass `skillValidation` to `packPlugin` to check the packed skills and Markdown references before writing, or call the validator directly:

```ts
import { validateSkillContracts } from "@heliasar/mcp-kit/plugin";

validateSkillContracts({
  skills: { "skills/search/SKILL.md": "Use `find_items` and read structuredContent.items." },
  tools: [
    {
      name: "find_items",
      inputSchema: { type: "object", properties: { query: { type: "string" } } },
      outputFields: ["items"],
      requiredScopes: ["read"],
    },
  ],
  oauth: { baseScopes: ["read"], defaultScopes: ["read"] },
});
```

Use inline `tool_name({"query":"example"})`, or a fenced JSON object beneath the tool name or containing `tool` and `arguments`. Schemas can be Zod or JSON Schema (types, required keys, additional properties and array items). List non-tool identifiers in `allowedIdentifierTokens`. The default private-host, filesystem and credential checks can be replaced with `forbiddenPatterns`. Document confirmation or preview before execution for destructive or confirmation-required tools.

### 7. Publish from any connector language

Run the Bun CLI from a kit checkout; no kit install or TypeScript runtime is needed in the connector. Use the **original ChatGPT archive**, not the stripped secondary output. Alternatively pass a staged directory containing the same files.

```sh
bun /path/to/mcp-kit/bin/publish-marketplace.mjs --archive dist/example.tar.gz \
  --marketplace-dir ../heliasar-marketplace --dry-run
bun /path/to/mcp-kit/bin/publish-marketplace.mjs --plugin-dir staging \
  --marketplace-dir ../heliasar-marketplace --push
```

`--config publish.json` accepts `packCommand`, one of `archive` or `pluginDir`, `category`, `allowPrerelease`, `repoUrl` and `branch`. CLI flags take precedence. Paths are relative to the caller's working directory. A trusted `--pack-command` runs first (default staging directory: current directory). Dry runs skip packing and report the existing artifact's planned changes without writing to the checkout. **Without a marketplace directory, publication uses a temporary clone and pushes automatically** unless dry-running. With a directory, it commits only the managed files and pushes only on request. Use a dedicated checkout: publication owns the plugin subtree, README and both catalogs: `.agents/plugins/marketplace.json` and the `.claude-plugin/marketplace.json` derived from it for Claude Code.

`publishMarketplace(options)` filters Overseer's allowlist, moves server OAuth details to `extensions.overseer.mcpAuth`, and rejects missing relative icons. Prereleases require `--allow-prerelease`. The catalog records the transformed SHA-256 digest excluding the manifest version, plus source repository and commit when available (override with `--source-repo` and `--source-commit`). Unchanged bundles keep their version unless explicitly upgraded; changed bundles automatically advance the patch when needed.

Example caller workflow (the environment must provide access to the marketplace deploy key):

```yaml
on:
  push:
    branches: [main]
  release:
    types: [published]
concurrency:
  group: heliasar-marketplace-example-${{ github.ref }}
  cancel-in-progress: false
jobs:
  publish:
    uses: becksclair/mcp-kit/.github/workflows/publish-marketplace-plugin.yml@<40-char-commit-sha>
    with:
      kit_ref: <40-char-commit-sha>
      setup_command: bun install --frozen-lockfile
      pack_command: bun run plugin
      archive: dist/example.tar.gz
    secrets:
      HELIASAR_MARKETPLACE_DEPLOY_KEY: ${{ secrets.HELIASAR_MARKETPLACE_DEPLOY_KEY }}
```

Set `guard_paths` to the space-separated inputs affecting your artifact: stable releases must match those paths on main. Packing runs in a separate unprivileged job with no deploy-key access, and publishing runs on a clean runner pinned to the immutable 40-character `kit_ref` SHA.

### 8. Conformance and post-deploy checks

Import assertions from `@heliasar/mcp-kit/conformance` in any test runner:

- `assertOAuthDiscoveryAndAuth` checks metadata and calls your read/write probe with both tokens. Use a disposable fixture; this is **not** a production check.
- `assertToolContracts(list, results)` checks the list byte budget, schemas, annotations and sample structured outputs.
- `assertMarketplaceArchiveCompatibility(chat, market)` compares maps of paths to buffers. `assertMarketplaceSkillUpgrade(before, after, repeat, path, expected)` checks three publication snapshots (publisher results plus installed file maps).
- `assertWidgetLayoutConformance` checks measured inline dimensions, theme samples and mode transitions. `assertUntrustedDataGuard` verifies an injection sentinel stays inside marked data and no unexpected calls occurred.

After deployment, run `runConnectorSmoke(options)` from `@heliasar/mcp-kit/smoke` or the installed CLI:

```sh
smoke-connector --base-url https://example.org --mcp-path /mcp \
  --private-paths /healthz --icon-paths /logo.png --check-auth-server
# With SMOKE_BEARER_TOKEN set to a read-only token:
smoke-connector --base-url https://example.org --read-tool find_items \
  --read-args-json '{"query":"example"}' --widget-uri ui://example/index.html
```

Paths are comma-separated. Public checks verify the Bearer challenge, protected-resource metadata, 404 for private paths (default `/healthz`), supplied PNGs and optionally authorization-server discovery. A token enables initialization and tool listing. Only specify a trusted read tool: the runner requires explicit `readOnlyHint: true` and `destructiveHint: false`. Widget checks verify CSP and same-origin asset responses. Prefer the environment variable over `--bearer-token` to avoid exposing secrets in process listings.

### 9. Wake agents with MCP Events

`createMcpEventsHandler` answers event discovery and subscription requests on the same authenticated endpoint as your tools. Pass it to `createMcpHttpApp` and the app also advertises `events` in its `initialize` result and serves tools on `2026-07-28`. That covers ChatGPT, which discovers on `2026-07-28`, and Overseer, which initializes on `2025-11-25`.

```ts
const interceptRpc = createMcpEventsHandler({
  serverInfo: { name: "example", version: "1.0.0" },
  listEvents: () => [inboxEvent],
  subscribe: async (req, { name, arguments: args, delivery, ttlMs }) => {
    const id = subscriptionId(req.auth, name, args, delivery.url);
    await sendVerificationEcho(delivery.url, id, delivery.secret);
    const expiresAt = store.upsert({ id, name, args, delivery, ttlMs });
    return { id, refreshBefore: new Date(expiresAt).toISOString() };
  },
  unsubscribe: (req, { name, arguments: args, delivery }) =>
    store.remove(subscriptionId(req.auth, name, args, delivery.url)),
});
```

Your connector owns storage and delivery. Keep the subscription `id` stable across refreshes, replace the stored secret when a refresh changes it, and stop delivering at `refreshBefore`.

```ts
const body = JSON.stringify({
  eventId,
  name,
  timestamp: occurredAt.toISOString(),
  data,
  cursor: null,
});

// For each attempt:
const headers = signWebhook({ webhookId: eventId, subscriptionId: id, secret, body });
const response = await fetch(url, { method: "POST", headers, body, redirect: "manual" });
```

Reuse `eventId` and `body` across retries and sign each attempt again, because receivers deduplicate by ID and reject old timestamps. Retry network errors, `429` and `5xx`. Stop on `410` (revoked) and `413` (too large). `data` must match the event's `payloadSchema`. Overseer accepts bodies up to 64 KiB, so send a pointer and let the agent read the full record with a tool.
