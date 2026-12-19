import { McpRequestError, McpSession, McpTimeoutError } from "../smoke/client.js";
import { createSigningKey } from "./keys.mjs";
import { sandboxProxyHtml } from "./sandbox.js";

/** A saved tool call, or a canned result rendered with a resource and no tool call. */
export type Scenario =
  | { id: string; label?: string; tool: string; args?: Record<string, unknown> }
  | { id: string; label?: string; uri: string; result: Record<string, unknown> };

export interface DevHostOptions {
  /** Exact `iss` claim the connector expects. */
  issuer: string;
  /** Exact `sub` claim the connector expects. */
  subject: string;
  /** Scopes the page can grant; all start checked. */
  scopes: string[];
  scenarios?: Scenario[];
  /** Host page port on 127.0.0.1. Defaults to an ephemeral port. */
  port?: number;
  /**
   * Milliseconds to wait for each MCP request before reporting it as timed out. Defaults to
   * 120000. A timed-out call is never retried, and the connector may still complete it.
   */
  requestTimeoutMs?: number;
}

export interface DevHost {
  /** Host page, `http://127.0.0.1:<port>/`. */
  readonly url: string;
  /** Ephemeral Ed25519 JWKS, `http://127.0.0.1:<port>/keys`. Pass it to the connector. */
  readonly jwksUrl: string;
  /** Points the host at a loopback MCP endpoint; the exact string becomes each token's `aud`. */
  connect(mcpUrl: string): Promise<void>;
  /** Tells open pages to re-read the widget and replay the last result without calling a tool. */
  reload(): void;
  close(): Promise<void>;
}

type Json = Record<string, unknown>;
type BunServer = ReturnType<typeof Bun.serve>;

const HOST = "127.0.0.1";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const PROXIED_METHODS = new Set(["tools/list", "tools/call", "resources/list", "resources/read"]);
const PAGE_DIR = new URL("./page/", import.meta.url);
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

let pageBundle: Promise<string> | undefined;

function buildPage(): Promise<string> {
  pageBundle ??= (async () => {
    const result = await Bun.build({
      entrypoints: [Bun.fileURLToPath(new URL("host.ts", PAGE_DIR))],
      target: "browser",
      minify: true,
      throw: false,
    });
    const output = result.outputs[0];
    if (!result.success || !output) {
      pageBundle = undefined;
      throw new Error(`dev host page failed to build: ${result.logs.join("\n")}`);
    }

    return output.text();
  })();

  return pageBundle;
}

function validateOptions(options: DevHostOptions): void {
  if (!options.issuer) throw new TypeError("startDevHost: issuer is required");
  if (!options.subject) throw new TypeError("startDevHost: subject is required");
  if (!Array.isArray(options.scopes) || options.scopes.some((scope) => !SCOPE_TOKEN.test(scope)))
    throw new TypeError("startDevHost: scopes must be OAuth scope tokens (no spaces or quotes)");

  const timeout = options.requestTimeoutMs;
  if (timeout !== undefined && !(Number.isInteger(timeout) && timeout > 0))
    throw new TypeError("startDevHost: requestTimeoutMs must be a positive integer");

  const ids = new Set<string>();
  for (const scenario of options.scenarios ?? []) {
    if (!scenario.id || ids.has(scenario.id))
      throw new TypeError(`startDevHost: scenario id "${scenario.id}" is missing or duplicated`);

    ids.add(scenario.id);
    const shape = scenario as Partial<Record<"tool" | "uri" | "result", unknown>>;
    if (typeof shape.tool !== "string" && !(typeof shape.uri === "string" && shape.result))
      throw new TypeError(`startDevHost: scenario "${scenario.id}" needs tool, or uri and result`);
  }
}

function parseLoopbackUrl(mcpUrl: string): URL {
  let url: URL;
  try {
    url = new URL(mcpUrl);
  } catch {
    throw new TypeError(`connect: ${JSON.stringify(mcpUrl)} is not a URL`);
  }

  if (url.protocol !== "http:" || !LOOPBACK_HOSTS.has(url.hostname) || url.username || url.password)
    throw new TypeError(`connect: ${mcpUrl} must be a plain http:// loopback URL`);

  return url;
}

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return Response.json(body, {
    status,
    headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", ...headers },
  });
}

function refuse(status: number, message: string): Response {
  return json({ error: { message } }, status);
}

function hostPageHeaders(sandboxOrigin: string, type: string): Record<string, string> {
  return {
    "Content-Type": type,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": [
      "default-src 'none'",
      "script-src 'self'",
      "style-src 'self'",
      "img-src 'self' data:",
      "connect-src 'self'",
      `frame-src ${sandboxOrigin}`,
      "base-uri 'none'",
      "form-action 'none'",
      "frame-ancestors 'none'",
    ].join("; "),
  };
}

function serve(
  port: number,
  fetch: (req: Request, server: BunServer) => Response | Promise<Response>,
) {
  return Bun.serve({ hostname: HOST, port, fetch, development: false });
}

/**
 * Starts the loopback dev host: the host page with its JSON API and JWKS on one origin, and the
 * widget sandbox proxy on a second. Nothing reads the environment; the caller passes everything.
 */
export async function startDevHost(options: DevHostOptions): Promise<DevHost> {
  validateOptions(options);

  const scopes = [...new Set(options.scopes)];
  const scenarios = options.scenarios ?? [];
  const key = createSigningKey({ issuer: options.issuer, subject: options.subject });
  const page = await buildPage();
  const [html, css] = await Promise.all([
    Bun.file(new URL("index.html", PAGE_DIR)).text(),
    Bun.file(new URL("host.css", PAGE_DIR)).text(),
  ]);

  let target: { url: URL; audience: string } | undefined;
  let sessions = new Map<string, McpSession>();
  // The URL pages see once connect() has verified it; `target` is where calls go.
  let announced: string | undefined;
  const streams = new Set<ReadableStreamDefaultController<string>>();

  const broadcast = (event: Json) => {
    const frame = `data: ${JSON.stringify(event)}\n\n`;
    for (const stream of streams) {
      try {
        stream.enqueue(frame);
      } catch {
        streams.delete(stream);
      }
    }
  };

  const sessionFor = (granted: string[]) => {
    const current = target!;
    const selection = granted.join(" ");
    let session = sessions.get(selection);
    if (!session) {
      session = new McpSession(
        current.url,
        () => key.sign(current.audience, granted),
        options.requestTimeoutMs,
        "mcp-kit-dev-host",
      );
      sessions.set(selection, session);
    }

    return session;
  };

  const closeSessions = async () => {
    const previous = [...sessions.values()];
    sessions = new Map();
    await Promise.all(previous.map((session) => session.close()));
  };

  let sandboxOrigin = "";
  let hostOrigin = "";
  const sandbox = serve(0, (req) => {
    const url = new URL(req.url);
    if (req.headers.get("host") !== new URL(sandboxOrigin).host)
      return refuse(403, "unexpected Host header");
    if (req.method !== "GET" || url.pathname !== "/sandbox.html") return refuse(404, "not found");

    return new Response(sandboxProxyHtml(hostOrigin), {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        // Only framing is restricted here: the widget's srcdoc frame inherits this document's
        // policy, and its declared CSP is applied inside it.
        "Content-Security-Policy": `frame-ancestors ${hostOrigin}`,
      },
    });
  });
  sandboxOrigin = `http://${HOST}:${sandbox.port}`;

  const api = async (req: Request, url: URL, server: BunServer): Promise<Response> => {
    const origin = req.headers.get("origin");
    const site = req.headers.get("sec-fetch-site");
    if ((origin !== null && origin !== hostOrigin) || (site !== null && site !== "same-origin"))
      return refuse(403, "cross-origin request rejected");

    if (req.method === "GET" && url.pathname === "/api/state") {
      return json({
        connected: announced !== undefined,
        mcpUrl: announced,
        issuer: options.issuer,
        subject: options.subject,
        scopes,
        scenarios,
        sandboxUrl: `${sandboxOrigin}/sandbox.html`,
      });
    }

    if (req.method === "GET" && url.pathname === "/api/events") {
      server.timeout(req, 0);
      let controller!: ReadableStreamDefaultController<string>;
      const stream = new ReadableStream<string>({
        start(created) {
          controller = created;
          streams.add(created);
          created.enqueue(": connected\n\n");
        },
        cancel() {
          streams.delete(controller);
        },
      });

      return new Response(stream, {
        headers: {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    }

    if (req.method === "POST" && url.pathname === "/api/mcp") {
      if (!req.headers.get("content-type")?.startsWith("application/json"))
        return refuse(415, "expected application/json");

      const body = (await req.json().catch(() => undefined)) as
        | { method?: unknown; params?: unknown; scopes?: unknown }
        | undefined;
      const method = typeof body?.method === "string" ? body.method : "";
      if (!PROXIED_METHODS.has(method))
        return refuse(400, `method not proxied: ${method || "(none)"}`);

      const requested = Array.isArray(body?.scopes) ? body.scopes : [];
      if (requested.some((scope) => typeof scope !== "string" || !scopes.includes(scope)))
        return refuse(400, "scopes must be a subset of the configured scopes");
      if (!target)
        return refuse(409, "no connector yet: the host script has not called connect(mcpUrl)");

      const granted = scopes.filter((scope) => requested.includes(scope));
      const params = body?.params && typeof body.params === "object" ? (body.params as Json) : {};
      const auth = {
        iss: options.issuer,
        sub: options.subject,
        aud: target.audience,
        scope: granted.join(" "),
      };
      try {
        return json({ result: await sessionFor(granted).request(method, params), auth });
      } catch (error) {
        const failure =
          error instanceof McpRequestError
            ? { message: error.message, status: error.status, code: error.code, data: error.data }
            : { message: error instanceof Error ? error.message : String(error) };

        return json({ error: failure, auth }, error instanceof McpTimeoutError ? 504 : 502);
      }
    }

    return refuse(404, "not found");
  };

  const host = serve(options.port ?? 0, async (req, server) => {
    const url = new URL(req.url);
    if (req.headers.get("host") !== new URL(hostOrigin).host)
      return refuse(403, "unexpected Host header");

    if (url.pathname === "/keys" && req.method === "GET") return json(key.jwks);
    if (url.pathname.startsWith("/api/")) return api(req, url, server);
    if (req.method !== "GET") return refuse(405, "method not allowed");

    if (url.pathname === "/")
      return new Response(html, {
        headers: hostPageHeaders(sandboxOrigin, "text/html; charset=utf-8"),
      });
    if (url.pathname === "/host.css")
      return new Response(css, {
        headers: hostPageHeaders(sandboxOrigin, "text/css; charset=utf-8"),
      });
    if (url.pathname === "/host.js")
      return new Response(page, {
        headers: hostPageHeaders(sandboxOrigin, "text/javascript; charset=utf-8"),
      });

    return refuse(404, "not found");
  });
  hostOrigin = `http://${HOST}:${host.port}`;

  let closed = false;

  return {
    url: `${hostOrigin}/`,
    jwksUrl: `${hostOrigin}/keys`,

    async connect(mcpUrl) {
      if (closed) throw new Error("connect: the dev host is closed");

      const url = parseLoopbackUrl(mcpUrl);
      target = { url, audience: mcpUrl };
      announced = undefined;
      await closeSessions();
      await sessionFor(scopes).request("tools/list");
      announced = mcpUrl;
      broadcast({ type: "connected", mcpUrl });
    },

    reload() {
      if (closed) return;

      broadcast({ type: "reload" });
    },

    async close() {
      if (closed) return;

      closed = true;
      for (const stream of streams) {
        try {
          stream.close();
        } catch {
          // Already closed by the page.
        }
      }
      streams.clear();
      await closeSessions();
      await Promise.all([host.stop(true), sandbox.stop(true)]);
    },
  };
}
