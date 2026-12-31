import { randomUUID } from "node:crypto";
import { createServer as createHttpServer } from "node:http";
import type { IncomingHttpHeaders, Server as HttpServer } from "node:http";
import type { AddressInfo } from "node:net";
import { performance } from "node:perf_hooks";
import {
  getOAuthProtectedResourceMetadataUrl,
  hostHeaderValidation,
} from "@modelcontextprotocol/express";
import { NodeStreamableHTTPServerTransport } from "@modelcontextprotocol/node";
import {
  OAuthError,
  OAuthErrorCode,
  bearerAuthChallengeResponse,
  checkResourceAllowed,
  resourceUrlFromServerUrl,
  verifyBearerToken,
} from "@modelcontextprotocol/server";
import type {
  AuthInfo,
  McpServer,
  OAuthTokenVerifier,
  ServerCapabilities,
} from "@modelcontextprotocol/server";
import express from "express";
import type {
  ErrorRequestHandler,
  Express,
  Request,
  RequestHandler,
  Response,
  Router,
} from "express";
import {
  AuthUnavailableError,
  composeTokenVerifiers,
  createExternalJwtVerifier,
  createProtectedResourceMetadataRouter,
  createSingleOwnerOAuth,
  StaticKeyStore,
  StaticKeyVerifier,
  strictBearerHeaderMiddleware,
} from "./auth/index.js";
import type { ExternalJwtVerifierOptions, SingleOwnerOAuthOptions } from "./auth/index.js";
import { externalJwtIssuerIdentifier } from "./auth/verifier.js";

export type McpServerLike = Pick<McpServer, "connect" | "close">;

export type McpAuthConfig =
  | { mode: "none" }
  | ({
      mode: "embedded";
      requiredScopes?: string[];
    } & Omit<SingleOwnerOAuthOptions, "publicBaseUrl" | "resourceUrl" | "serviceName">)
  | ({
      mode: "external-jwt";
      /** Overrides the issuer advertised in discovery. URL entries use their full `href`. */
      authorizationServers?: Array<string | URL>;
      scopesSupported?: string[];
      logoUri?: string | URL;
    } & Omit<ExternalJwtVerifierOptions, "audience" | "resource">)
  | {
      mode: "custom";
      verifier: OAuthTokenVerifier;
      router?: Router;
      requiredScopes?: string[];
      authorizationServers?: Array<string | URL>;
      scopesSupported?: string[];
    };

export type ClientLabel = "openai" | "grok" | "other";

export function clientLabel(
  headers: IncomingHttpHeaders | Record<string, string | string[] | undefined>,
): ClientLabel {
  let raw = headers["user-agent"];
  if (raw === undefined) {
    for (const [key, value] of Object.entries(headers)) {
      if (key.toLowerCase() === "user-agent") {
        raw = value;
        break;
      }
    }
  }

  const agent = (Array.isArray(raw) ? raw.join(",") : (raw ?? "")).toLowerCase();
  if (agent.includes("openai")) return "openai";
  if (agent.includes("grok")) return "grok";

  return "other";
}

export interface RequestLogEvent {
  event: "http_request";
  requestId: string;
  cfRay?: string;
  clientLabel?: ClientLabel;
  method: string;
  path: string;
  status: number;
  durationMs: number;
}

export interface CreateMcpHttpAppOptions {
  /** Human-readable service name for health, metadata, and consent page. */
  serviceName: string;
  /** Semantic version advertised on `/healthz`. */
  version: string;
  /** Public base URL (e.g. `https://mail.example.com` or `http://127.0.0.1:8787`). */
  publicBaseUrl: string | URL;
  /** Path where MCP Streamable HTTP is mounted. Defaults to `"/mcp"`. */
  mcpPath?: string;
  /** Factory invoked per stateless `POST /mcp` request. */
  createServer: (
    auth: AuthInfo | undefined,
    req: Request,
  ) => McpServerLike | Promise<McpServerLike>;
  /** Authentication strategy: embedded OAuth 2.1, external JWT, custom verifier, or none. */
  auth: McpAuthConfig;
  /** Optional SQLite path (or existing `StaticKeyStore`) for static API keys alongside OAuth/JWT. */
  staticKeys?: string | StaticKeyStore;
  /** Additional allowed `Host` header hostnames (public origin host and loopback are always allowed). */
  allowedHosts?: string[];
  /** Require browser requests to carry the exact public `Origin`, excluding optional path prefixes. */
  sameOrigin?: boolean | { excludePaths?: readonly string[] };
  /** Enable Express `trust proxy` (set `true` behind Cloudflare Tunnel / reverse proxies). */
  trustProxy?: boolean;
  /** Maximum JSON request body size on `/mcp`. Defaults to `"4mb"`. */
  maxBodySize?: string;
  /** Maximum concurrent in-flight HTTP requests before returning 503. Defaults to `64`. */
  maxConcurrentRequests?: number;
  /** Per-request timeout in milliseconds. Responds 504 when the response has not started. */
  requestTimeoutMs?: number;
  /** Return pure JSON responses instead of SSE streams on `POST /mcp`. Defaults to `true`. */
  enableJsonResponse?: boolean;
  /** Optional PNG icon served at `/logo.png` and `/favicon.png`. */
  logoPng?: Buffer;
  /** Optional path redactor for access logs (e.g. masking one-time download tokens). */
  redactPath?: (pathname: string) => string;
  /** Structured access log sink. Defaults to a no-op so callers control logging. */
  onLog?: (event: RequestLogEvent) => void;
  /** Optional hook to mount extra routes before the 404/error handlers. */
  configureApp?: (app: Express, context: { bearerAuth?: RequestHandler; resourceUrl: URL }) => void;
  /** Optional JSON-RPC interceptor mounted before `NodeStreamableHTTPServerTransport` (e.g. MCP Events). */
  interceptRpc?: (req: Request, res: Response) => Promise<boolean> | boolean;
  /** Optional health details merged into `/healthz`. */
  healthDetails?: () => Record<string, unknown>;
  /** Optional replacement `/healthz` handler. */
  healthCheck?: () =>
    | { status?: number; body: Record<string, unknown> }
    | Promise<{ status?: number; body: Record<string, unknown> }>;
  /** Optional app-owned cleanup callback invoked alongside store cleanup timers. */
  onCleanup?: () => void | Promise<void>;
  /** Optional app-owned shutdown callback invoked during `runtime.close()` / `serveMcpApp()` teardown. */
  onClose?: () => void | Promise<void>;
}

export interface McpHttpRuntime {
  app: Express;
  resourceUrl: URL;
  staticKeyStore?: StaticKeyStore;
  cleanup(): void;
  close(): Promise<void>;
}

export interface ServeMcpAppOptions {
  host?: string;
  port: number;
  cleanupIntervalMs?: number;
  drainTimeoutMs?: number;
  registerSignals?: boolean;
}

export interface RunningMcpServer {
  url: string;
  port: number;
  server: HttpServer;
  close(): Promise<void>;
}

const CF_RAY_RE = /^[a-f0-9]{16}-[A-Z]{3}$/;

export function createSecurityHeadersMiddleware(isHttps: boolean): RequestHandler {
  return (_req, res, next) => {
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Frame-Options", "DENY");
    res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
    if (isHttps) {
      res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    }

    next();
  };
}

const defaultErrorHandler: ErrorRequestHandler = (error, _req, res, _next) => {
  if (res.headersSent) {
    if (!res.writableEnded) res.destroy();
    return;
  }

  const status =
    typeof error?.status === "number" && error.status >= 400 && error.status < 500
      ? error.status
      : 500;
  res.status(status).json({ error: status >= 500 ? "internal_error" : "bad_request" });
};

function matchesExcludedPath(pathname: string, excludePaths: readonly string[]): boolean {
  return excludePaths.some((prefix) => {
    if (pathname === prefix) return true;
    if (prefix.endsWith("/")) return pathname.startsWith(prefix);

    return pathname.startsWith(`${prefix}/`);
  });
}

const CACHEABLE_METHODS = new Set([
  "tools/list",
  "prompts/list",
  "resources/list",
  "resources/templates/list",
  "resources/read",
]);

/**
 * Lets the 2025 transport serve one `2026-07-28` request: it rejects that version header and omits
 * the result fields the revision requires.
 */
function serveStatelessRevision(req: Request, transport: NodeStreamableHTTPServerTransport): void {
  req.headers["mcp-protocol-version"] = "2025-11-25";
  req.headers.accept = "application/json, text/event-stream";

  const cacheable = CACHEABLE_METHODS.has(req.body?.method);
  const send = transport.send.bind(transport);
  transport.send = (message, options) => {
    if (!("result" in message)) return send(message, options);

    const result = {
      resultType: "complete",
      ...(cacheable && { ttlMs: 0, cacheScope: "private" }),
      ...message.result,
    };
    return send({ ...message, result }, options);
  };
}

/**
 * Builds a hardened Express 5 app hosting a stateless Streamable HTTP MCP endpoint with either
 * embedded OAuth 2.1, external-issuer JWT verification, custom bearer verification, or open access.
 */
export function createMcpHttpApp(options: CreateMcpHttpAppOptions): McpHttpRuntime {
  const baseUrl = new URL(options.publicBaseUrl);
  const mcpPath = options.mcpPath ?? "/mcp";
  const mcpUrl = new URL(mcpPath, baseUrl);
  const resourceUrl = resourceUrlFromServerUrl(mcpUrl);
  const cleanups: Array<() => void | Promise<void>> = [];
  const closers: Array<() => void | Promise<void>> = [];
  if (options.onCleanup) cleanups.push(options.onCleanup);
  if (options.onClose) closers.push(options.onClose);

  const app = express();
  app.disable("x-powered-by");
  app.disable("etag");
  if (options.trustProxy) app.set("trust proxy", 1);

  const allowedHosts = [
    ...new Set([
      baseUrl.hostname.toLowerCase(),
      "127.0.0.1",
      "localhost",
      "::1",
      ...(options.allowedHosts ?? []).map((host) => host.toLowerCase()),
    ]),
  ];
  app.use(hostHeaderValidation(allowedHosts));
  app.use(createSecurityHeadersMiddleware(baseUrl.protocol === "https:"));

  if (options.sameOrigin) {
    const excludePaths = options.sameOrigin === true ? [] : (options.sameOrigin.excludePaths ?? []);
    const expectedOrigin = baseUrl.origin;

    app.use((req, res, next) => {
      const origin = req.headers.origin;
      if (origin === undefined) {
        next();
        return;
      }

      if (matchesExcludedPath(req.path, excludePaths)) {
        next();
        return;
      }

      let normalizedOrigin: string | undefined;
      try {
        normalizedOrigin = new URL(origin).origin;
      } catch {
        normalizedOrigin = undefined;
      }

      if (
        req.headersDistinct.origin?.length !== 1 ||
        origin === "null" ||
        normalizedOrigin !== expectedOrigin ||
        origin !== expectedOrigin
      ) {
        res.status(403).json({ error: "forbidden_origin" });
        return;
      }

      next();
    });
  }

  const maxConcurrent = options.maxConcurrentRequests ?? 64;
  let pending = 0;

  app.use((req, res, next) => {
    const started = performance.now();
    const requestId = randomUUID();
    const rawPath = req.originalUrl.split("?", 1)[0] ?? req.path;
    const safePath = options.redactPath ? options.redactPath(rawPath) : rawPath;
    const ray = req.get("cf-ray");

    res.setHeader("X-Request-ID", requestId);
    res.locals.requestId = requestId;

    if (options.onLog) {
      const log = options.onLog;
      res.once("finish", () => {
        log({
          event: "http_request",
          requestId,
          ...(ray && CF_RAY_RE.test(ray) ? { cfRay: ray } : {}),
          clientLabel: clientLabel(req.headers),
          method: req.method,
          path: safePath,
          status: res.statusCode,
          durationMs: Math.round(performance.now() - started),
        });
      });
    }

    if (pending >= maxConcurrent) {
      res.setHeader("Retry-After", "1");
      res.status(503).json({ error: "server_busy" });
      return;
    }

    pending += 1;
    res.once("close", () => {
      pending = Math.max(0, pending - 1);
    });
    next();
  });

  const requestTimeoutMs = options.requestTimeoutMs;
  if (
    typeof requestTimeoutMs === "number" &&
    Number.isFinite(requestTimeoutMs) &&
    requestTimeoutMs > 0
  ) {
    app.use((_req, res, next) => {
      const timer = setTimeout(() => {
        if (!res.headersSent) {
          res.status(504).json({ error: "request_timeout" });
        }
      }, requestTimeoutMs);
      const clearTimer = () => clearTimeout(timer);

      res.once("finish", clearTimer);
      res.once("close", clearTimer);
      next();
    });
  }

  // Set up authentication strategy.
  let staticKeyStore: StaticKeyStore | undefined;
  let staticKeyVerifier: StaticKeyVerifier | undefined;
  if (options.staticKeys) {
    const store =
      typeof options.staticKeys === "string"
        ? new StaticKeyStore(options.staticKeys)
        : options.staticKeys;
    staticKeyStore = store;
    staticKeyVerifier = new StaticKeyVerifier(store, resourceUrl);
    cleanups.push(() => {
      store.cleanupExpired();
    });
    if (typeof options.staticKeys === "string") closers.push(() => store.close());
  }

  let primaryVerifier: OAuthTokenVerifier | undefined;
  let requiredScopes: string[] = [];

  if (options.auth.mode === "embedded") {
    const { mode: _mode, requiredScopes: reqScopes, ...oauthOpts } = options.auth;
    const embedded = createSingleOwnerOAuth({
      ...oauthOpts,
      publicBaseUrl: baseUrl,
      resourceUrl,
      serviceName: options.serviceName,
      logoUri: oauthOpts.logoUri ?? (options.logoPng ? new URL("/logo.png", baseUrl) : undefined),
    });
    app.use(embedded.router);
    primaryVerifier = embedded.verifier;
    requiredScopes = reqScopes ?? [];
    cleanups.push(() => {
      embedded.store.cleanupExpired();
    });
    closers.push(() => embedded.close());
  } else if (options.auth.mode === "external-jwt") {
    const {
      mode: _mode,
      authorizationServers,
      scopesSupported,
      logoUri,
      ...jwtOpts
    } = options.auth;
    app.use(
      createProtectedResourceMetadataRouter({
        resourceUrl,
        authorizationServers: authorizationServers ?? [externalJwtIssuerIdentifier(jwtOpts.issuer)],
        scopesSupported: scopesSupported ?? jwtOpts.requiredScopes,
        resourceName: options.serviceName,
        resourceDocumentation: baseUrl,
        logoUri: logoUri ?? (options.logoPng ? new URL("/logo.png", baseUrl) : undefined),
      }),
    );
    primaryVerifier = createExternalJwtVerifier({
      ...jwtOpts,
      audience: resourceUrl.href,
      resource: resourceUrl,
    });
    requiredScopes = jwtOpts.requiredScopes ?? [];
  } else if (options.auth.mode === "custom") {
    if (options.auth.router) app.use(options.auth.router);
    if (options.auth.authorizationServers) {
      app.use(
        createProtectedResourceMetadataRouter({
          resourceUrl,
          authorizationServers: options.auth.authorizationServers,
          scopesSupported: options.auth.scopesSupported,
          resourceName: options.serviceName,
          resourceDocumentation: baseUrl,
        }),
      );
    }

    primaryVerifier = options.auth.verifier;
    requiredScopes = options.auth.requiredScopes ?? [];
  }

  const combinedVerifier =
    staticKeyVerifier && primaryVerifier
      ? composeTokenVerifiers(staticKeyVerifier, primaryVerifier)
      : (primaryVerifier ?? staticKeyVerifier);

  const bearerAuthOptions = combinedVerifier
    ? {
        verifier: combinedVerifier,
        requiredScopes,
        expectedResource: resourceUrl,
        resourceMetadataUrl: getOAuthProtectedResourceMetadataUrl(resourceUrl),
      }
    : undefined;
  const bearerAuth: RequestHandler | undefined = bearerAuthOptions
    ? async (req, res, next) => {
        try {
          req.auth = await verifyBearerToken(req.headers.authorization, bearerAuthOptions);
          if (res.headersSent) return;

          next();
        } catch (error) {
          if (res.headersSent) return;

          if (error instanceof AuthUnavailableError) {
            res.setHeader("Retry-After", "5");
            res.status(503).json({
              error: "temporarily_unavailable",
              error_description: "Authentication service unavailable",
            });
            return;
          }

          const response = bearerAuthChallengeResponse(error, bearerAuthOptions);
          const challenge = response.headers.get("WWW-Authenticate");
          if (challenge !== null) res.set("WWW-Authenticate", challenge);
          const body =
            error instanceof OAuthError
              ? error
              : new OAuthError(OAuthErrorCode.ServerError, "Internal Server Error");
          res.status(response.status).json(body.toResponseObject());
        }
      }
    : undefined;

  app.get("/healthz", async (_req, res) => {
    res.setHeader("Cache-Control", "no-store");
    if (options.healthCheck) {
      const result = await options.healthCheck();
      if (res.headersSent) return;

      res.status(result.status ?? 200).json(result.body);
      return;
    }

    res.json({
      ok: true,
      service: options.serviceName,
      version: options.version,
      ...(options.healthDetails ? options.healthDetails() : {}),
    });
  });

  if (options.logoPng) {
    const logo = options.logoPng;
    app.get(["/logo.png", "/favicon.png"], (_req, res) => {
      res.setHeader("Cache-Control", "public, max-age=86400");
      res.type("png").send(logo);
    });
  }

  app.get(mcpPath, (_req, res) => {
    res.setHeader("Allow", "POST");
    res.status(405).json({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32000, message: "Method Not Allowed" },
    });
  });

  app.delete(mcpPath, (_req, res) => {
    res.setHeader("Allow", "POST");
    res.status(405).json({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32000, message: "Stateless server has no sessions to delete" },
    });
  });

  const mcpAuthChain: RequestHandler[] = bearerAuth
    ? [strictBearerHeaderMiddleware, bearerAuth]
    : [];
  const jsonBody = express.json({
    limit: options.maxBodySize ?? "4mb",
    type: ["application/json", "application/*+json"],
  });

  app.post(
    mcpPath,
    ...mcpAuthChain,
    jsonBody,
    async (req: Request & { auth?: AuthInfo }, res: Response) => {
      res.setHeader("Cache-Control", "no-store");
      if (
        bearerAuth &&
        req.auth?.resource &&
        !checkResourceAllowed({
          requestedResource: req.auth.resource,
          configuredResource: resourceUrl,
        })
      ) {
        res.status(401).json({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32001, message: "Unauthorized resource" },
        });
        return;
      }

      if (options.interceptRpc && ((await options.interceptRpc(req, res)) || res.headersSent)) {
        return;
      }

      const server = await options.createServer(req.auth, req);
      if (res.headersSent) {
        await Promise.allSettled([server.close()]);
        return;
      }

      const transport = new NodeStreamableHTTPServerTransport({
        sessionIdGenerator: undefined,
        enableJsonResponse: options.enableJsonResponse ?? true,
      });

      const events = res.locals.mcpEvents as { stateless: boolean } | undefined;
      if (events && "server" in server) {
        // The SDK types omit the top-level `events` capability that hosts look for.
        (server as McpServer).server.registerCapabilities({ events: {} } as ServerCapabilities);
      }
      if (events?.stateless) serveStatelessRevision(req, transport);

      let closed = false;
      const cleanupConnection = async () => {
        if (closed) return;

        closed = true;
        await Promise.allSettled([transport.close(), server.close()]);
      };

      res.once("close", () => void cleanupConnection());

      try {
        await server.connect(transport);
        await transport.handleRequest(req, res, req.body);
      } finally {
        await cleanupConnection();
      }
    },
  );

  if (options.configureApp) {
    options.configureApp(app, { bearerAuth, resourceUrl });
  }

  app.use((_req, res) => {
    res.status(404).json({ error: "not_found" });
  });
  app.use(defaultErrorHandler);

  return {
    app,
    resourceUrl,
    staticKeyStore,
    cleanup() {
      for (const task of cleanups) {
        try {
          void Promise.resolve(task()).catch(() => {});
        } catch {
          // One store failing cleanup must not prevent the others from running.
        }
      }
    },
    async close() {
      let failed = false;
      let firstError: unknown;
      for (const closer of closers) {
        try {
          await closer();
        } catch (error) {
          if (!failed) {
            failed = true;
            firstError = error;
          }
        }
      }

      if (failed) throw firstError;
    },
  };
}

/**
 * Binds `runtime.app` to a TCP listener, runs periodic cleanup timers, and wires `SIGINT`/`SIGTERM`
 * graceful shutdown with bounded connection draining.
 */
export async function serveMcpApp(
  runtime: McpHttpRuntime,
  options: ServeMcpAppOptions,
): Promise<RunningMcpServer> {
  const host = options.host ?? "127.0.0.1";
  const server = createHttpServer(runtime.app);

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port, host, () => {
      server.off("error", reject);
      resolve();
    });
  });

  const address = server.address() as AddressInfo;
  const displayHost = host === "0.0.0.0" || host === "::" ? "127.0.0.1" : host;
  const url = `http://${displayHost.includes(":") ? `[${displayHost}]` : displayHost}:${address.port}`;

  runtime.cleanup();
  const cleanupTimer =
    options.cleanupIntervalMs !== 0
      ? setInterval(() => runtime.cleanup(), options.cleanupIntervalMs ?? 15 * 60_000)
      : undefined;
  cleanupTimer?.unref();

  let closing: Promise<void> | undefined;
  const close = () => {
    if (closing) return closing;

    closing = (async () => {
      if (cleanupTimer) clearInterval(cleanupTimer);

      const drainMs = options.drainTimeoutMs ?? 2_000;
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      const forceTimer = setTimeout(() => server.closeAllConnections(), drainMs);
      forceTimer.unref();
      await closed;
      clearTimeout(forceTimer);
      await runtime.close();
    })();

    return closing;
  };

  if (options.registerSignals !== false) {
    const onSignal = () => {
      void close().catch((error) => {
        process.exitCode = 1;
        console.error(error);
      });
    };
    process.once("SIGINT", onSignal);
    process.once("SIGTERM", onSignal);
  }

  return { url, port: address.port, server, close };
}
