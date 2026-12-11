import { createHash, timingSafeEqual } from "node:crypto";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import type { AuthInfo, OAuthTokenVerifier } from "@modelcontextprotocol/server";
import express from "express";
import type { Request, RequestHandler, Router } from "express";
import { OAuthGrantsStore, nowSeconds, randomToken, sha256Hex } from "./grants.js";
import type { RegisteredClient } from "./grants.js";
import { createProtectedResourceMetadataRouter } from "./verifier.js";

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;
const DEFAULT_MAX_CLIENTS = 64;
const DEFAULT_MAX_REDIRECT_URIS = 10;

export interface VerifiedCredential {
  subject: string;
  generation: string;
}

export interface StaticOAuthClient {
  clientId: string;
  clientName?: string;
  redirectUris: string[];
  scopes?: string[];
}

export interface SingleOwnerOAuthOptions {
  /** Public base URL of this server (origin, e.g. `https://mail.example.com` or `http://127.0.0.1:8787`). */
  publicBaseUrl: string | URL;
  /** Canonical protected MCP resource URL. Defaults to `${publicBaseUrl}/mcp`. */
  resourceUrl?: string | URL;
  /** SQLite path for grants, clients, and tokens (or `":memory:"`). */
  dbPath: string;
  /** Display name shown on the consent page and in RFC 9728 metadata. */
  serviceName: string;
  /** Scopes supported and advertised by this server. */
  scopesSupported: string[];
  /** Single owner passphrase/token. Required unless `verifyCredential` is supplied. */
  ownerToken?: string;
  /** Custom credential check (for multi-peer or rotated secret lookups). */
  verifyCredential?: (
    credential: string,
  ) => Promise<VerifiedCredential | undefined> | VerifiedCredential | undefined;
  /** Enable RFC 7591 Dynamic Client Registration. Defaults to `true`. */
  allowDynamicRegistration?: boolean;
  /** Allow loopback direct `POST /authorize` with `owner_token` for headless CLI minting. Defaults to `true`. */
  allowHeadlessLoopbackAuth?: boolean;
  /** Pre-registered clients accepted without DCR. */
  staticClients?: StaticOAuthClient[];
  /** Allowed non-loopback redirect URI hostnames for DCR (e.g. `["chatgpt.com", "claude.ai"]`). */
  allowedRedirectHosts?: string[];
  /** Maximum DCR clients stored before evicting oldest unused client. Defaults to `64`. */
  maxClients?: number;
  /** Access token lifetime in seconds. Defaults to 3600. */
  accessTokenTtlSeconds?: number;
  /** Refresh token lifetime in seconds. Defaults to 30 days. */
  refreshTokenTtlSeconds?: number;
  /** Logo URL advertised in RFC 9728 metadata. */
  logoUri?: string | URL;
  /** Disable built-in per-IP endpoint rate limiting (useful in unit tests). */
  disableRateLimit?: boolean;
}

export interface EmbeddedOAuthServer {
  router: Router;
  verifier: OAuthTokenVerifier;
  store: OAuthGrantsStore;
  close(): void;
}

export function isLoopbackHostname(hostname: string): boolean {
  return LOOPBACK_HOSTS.has(hostname.toLowerCase());
}

/**
 * Compares a requested redirect URI against a registered URI. Loopback URIs may differ in port
 * (RFC 8252 section 7.3); all other URIs must match exactly.
 */
export function redirectUriMatches(requested: string, registered: string): boolean {
  if (requested === registered) return true;

  let reqUrl: URL;
  let regUrl: URL;
  try {
    reqUrl = new URL(requested);
    regUrl = new URL(registered);
  } catch {
    return false;
  }

  if (!isLoopbackHostname(reqUrl.hostname) || !isLoopbackHostname(regUrl.hostname)) {
    return false;
  }

  return (
    reqUrl.protocol === regUrl.protocol &&
    reqUrl.hostname === regUrl.hostname &&
    reqUrl.pathname === regUrl.pathname &&
    reqUrl.search === regUrl.search
  );
}

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function constantTimeTokenMatch(expected: string, actual: string): boolean {
  const a = Buffer.from(sha256Hex(expected), "hex");
  const b = Buffer.from(sha256Hex(actual), "hex");

  return timingSafeEqual(a, b);
}

function uniqueParams(raw: string): URLSearchParams | undefined {
  const params = new URLSearchParams(raw);
  if ([...params.keys()].length !== new Set(params.keys()).size) return undefined;

  return params;
}

function parseFormBody(req: Request): URLSearchParams | undefined {
  if (typeof req.body !== "string") return undefined;

  return uniqueParams(req.body);
}

function readCookie(req: Request, name: string): string | undefined {
  const raw = req.headers.cookie ?? "";
  const prefix = `${name}=`;
  const matches = raw
    .split(";")
    .map((part) => part.trim())
    .filter((part) => part.startsWith(prefix));
  if (matches.length !== 1) return undefined;

  const value = matches[0]?.slice(prefix.length) ?? "";

  return /^[A-Za-z0-9_-]{32,64}$/.test(value) ? value : undefined;
}

function createMemoryRateLimiter(windowMs: number, maxRequests: number): RequestHandler {
  const hits = new Map<string, { count: number; resetAt: number }>();

  return (req, res, next) => {
    const now = Date.now();
    const key = req.ip ?? "unknown";
    const entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      if (hits.size > 4096) {
        for (const [k, v] of hits) {
          if (v.resetAt <= now) hits.delete(k);
        }
      }

      hits.set(key, { count: 1, resetAt: now + windowMs });
      next();
      return;
    }

    if (entry.count >= maxRequests) {
      res.status(429).json({
        error: "temporarily_unavailable",
        error_description: "Rate limit exceeded",
      });
      return;
    }

    entry.count += 1;
    next();
  };
}

function renderConsentPage(options: {
  serviceName: string;
  clientName: string;
  scopes: string[];
  flowId: string;
}): string {
  const service = escapeHtml(options.serviceName);
  const client = escapeHtml(options.clientName);
  const scopeText = escapeHtml(options.scopes.join(", ") || "default");
  const flow = escapeHtml(options.flowId);

  return `<!doctype html>
<html lang="en">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize ${service}</title>
<main style="font-family:system-ui,sans-serif;max-width:28rem;margin:4rem auto;padding:0 1rem">
  <h1>Authorize ${service}</h1>
  <p>Client <strong>${client}</strong> is requesting access (scopes: <code>${scopeText}</code>).</p>
  <form method="post" action="/authorize">
    <input type="hidden" name="flow" value="${flow}">
    <label style="display:block;margin:1rem 0">Owner password
      <input type="password" name="owner_token" required autocomplete="current-password" style="display:block;width:100%;margin-top:.25rem;padding:.5rem">
    </label>
    <button type="submit" style="padding:.5rem 1rem">Approve</button>
  </form>
</main>
</html>`;
}

function isRedirectUriAllowed(uri: string, allowedHosts: ReadonlySet<string>): boolean {
  let parsed: URL;
  try {
    parsed = new URL(uri);
  } catch {
    return false;
  }

  if (parsed.hash) return false;
  if (isLoopbackHostname(parsed.hostname)) {
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  }

  if (parsed.protocol !== "https:") return false;
  if (allowedHosts.size === 0) return true;

  return allowedHosts.has(parsed.hostname.toLowerCase());
}

const corsOpen: RequestHandler = (_req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  next();
};

/**
 * Creates a self-contained single-owner OAuth 2.1 Authorization Server router and bearer verifier
 * backed by `OAuthGrantsStore` (`node:sqlite`).
 */
export function createSingleOwnerOAuth(options: SingleOwnerOAuthOptions): EmbeddedOAuthServer {
  const baseUrl = new URL(options.publicBaseUrl);
  if (
    (baseUrl.protocol !== "https:" && !isLoopbackHostname(baseUrl.hostname)) ||
    baseUrl.search ||
    baseUrl.hash
  ) {
    throw new Error("publicBaseUrl must be an HTTPS origin (or loopback HTTP) with no query/hash.");
  }

  const issuer = baseUrl.href;
  const resourceUrl = options.resourceUrl ? new URL(options.resourceUrl) : new URL("/mcp", baseUrl);
  const resource = resourceUrl.href;
  const allowDcr = options.allowDynamicRegistration ?? true;
  const allowHeadless = options.allowHeadlessLoopbackAuth ?? true;
  const maxClients = options.maxClients ?? DEFAULT_MAX_CLIENTS;
  const allowedRedirectHosts = new Set(
    (options.allowedRedirectHosts ?? []).map((host) => host.toLowerCase()),
  );
  const supportedScopes = [...new Set(options.scopesSupported)];
  const cookieName = baseUrl.protocol === "https:" ? "__Host-mcp-oauth" : "mcp-oauth";
  const secureCookie = baseUrl.protocol === "https:";

  if (!options.ownerToken && !options.verifyCredential) {
    throw new Error("createSingleOwnerOAuth requires either `ownerToken` or `verifyCredential`.");
  }

  const verifyCredential =
    options.verifyCredential ??
    ((supplied: string): VerifiedCredential | undefined => {
      if (!options.ownerToken || !constantTimeTokenMatch(options.ownerToken, supplied)) {
        return undefined;
      }

      return { subject: "owner", generation: sha256Hex(options.ownerToken).slice(0, 16) };
    });

  const staticClients = new Map<string, RegisteredClient>();
  for (const client of options.staticClients ?? []) {
    staticClients.set(client.clientId, {
      client_id: client.clientId,
      client_id_issued_at: 0,
      client_name: client.clientName ?? client.clientId,
      redirect_uris: client.redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: client.scopes?.join(" "),
    });
  }

  const store = new OAuthGrantsStore({
    dbPath: options.dbPath,
    resource,
    accessTokenTtlSeconds: options.accessTokenTtlSeconds,
    refreshTokenTtlSeconds: options.refreshTokenTtlSeconds,
  });

  const lookupClient = (clientId: string): RegisteredClient | undefined =>
    staticClients.get(clientId) ?? (allowDcr ? store.getClient(clientId) : undefined);

  const normalizeScopes = (rawScope: string | null): string | undefined => {
    if (!rawScope || !rawScope.trim()) {
      return supportedScopes.join(" ");
    }

    const requested = rawScope.trim().split(/\s+/);
    if (requested.some((scope) => !supportedScopes.includes(scope) && scope !== "offline_access")) {
      return undefined;
    }

    const granted = supportedScopes.filter((scope) => requested.includes(scope));

    return granted.length > 0 ? granted.join(" ") : supportedScopes.join(" ");
  };

  const maybeLimit = (max: number): RequestHandler =>
    options.disableRateLimit ? (_req, _res, next) => next() : createMemoryRateLimiter(60_000, max);

  const formParser = express.text({
    type: "application/x-www-form-urlencoded",
    limit: "32kb",
    inflate: false,
  });
  const jsonParser = express.json({ limit: "32kb", inflate: false });

  const router = express.Router();

  // RFC 9728 Protected Resource Metadata (both root and path-qualified).
  router.use(
    createProtectedResourceMetadataRouter({
      resourceUrl,
      authorizationServers: [issuer],
      scopesSupported: supportedScopes,
      resourceName: options.serviceName,
      resourceDocumentation: baseUrl,
      logoUri: options.logoUri,
    }),
  );

  // RFC 8414 Authorization Server Metadata.
  const asMetadataPath = "/.well-known/oauth-authorization-server";
  router.options(asMetadataPath, corsOpen, (_req, res) => {
    res.status(204).end();
  });
  router.get(asMetadataPath, corsOpen, (_req, res) => {
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.json({
      issuer,
      authorization_endpoint: new URL("/authorize", baseUrl).href,
      token_endpoint: new URL("/token", baseUrl).href,
      revocation_endpoint: new URL("/revoke", baseUrl).href,
      ...(allowDcr ? { registration_endpoint: new URL("/register", baseUrl).href } : {}),
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["none"],
      revocation_endpoint_auth_methods_supported: ["none"],
      authorization_response_iss_parameter_supported: true,
      scopes_supported: supportedScopes,
    });
  });

  // RFC 7591 Dynamic Client Registration (optional).
  if (allowDcr) {
    router.options("/register", corsOpen, (_req, res) => {
      res.status(204).end();
    });
    router.post("/register", corsOpen, maybeLimit(20), jsonParser, (req, res) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      if (
        (body.token_endpoint_auth_method !== undefined &&
          body.token_endpoint_auth_method !== "none") ||
        Object.hasOwn(body, "client_secret")
      ) {
        res.status(400).json({
          error: "invalid_client_metadata",
          error_description:
            "Only public clients with token_endpoint_auth_method none and no client_secret are supported",
        });
        return;
      }

      const redirectUris = Array.isArray(body.redirect_uris)
        ? body.redirect_uris.filter((entry): entry is string => typeof entry === "string")
        : [];
      if (
        redirectUris.length === 0 ||
        redirectUris.length > DEFAULT_MAX_REDIRECT_URIS ||
        redirectUris.some((uri) => !isRedirectUriAllowed(uri, allowedRedirectHosts))
      ) {
        res.status(400).json({
          error: "invalid_redirect_uri",
          error_description: "One or more redirect_uris are invalid or disallowed",
        });
        return;
      }

      const clientName =
        typeof body.client_name === "string" && body.client_name.trim()
          ? body.client_name.trim().slice(0, 100)
          : "MCP Client";
      const client: RegisteredClient = {
        client_id: randomToken(),
        client_id_issued_at: nowSeconds(),
        client_name: clientName,
        redirect_uris: redirectUris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        ...(typeof body.scope === "string" ? { scope: body.scope } : {}),
      };

      if (!store.registerClientIfBelowLimit(client, maxClients)) {
        res.status(503).json({
          error: "temporarily_unavailable",
          error_description: "Client registration capacity reached",
        });
        return;
      }

      res.status(201).json(client);
    });
  }

  // OAuth 2.1 Authorization Endpoint (GET consent form).
  router.get("/authorize", maybeLimit(30), (req, res) => {
    const queryString = req.originalUrl.split(/\?(.*)/s)[1] ?? "";
    const params = uniqueParams(queryString);
    const clientId = params?.get("client_id") ?? "";
    const client = lookupClient(clientId);
    const redirectUri = params?.get("redirect_uri") ?? "";
    const challenge = params?.get("code_challenge") ?? "";
    const state = params?.get("state") ?? null;
    const requestedResource = params?.get("resource");
    const scope = params ? normalizeScopes(params.get("scope")) : undefined;

    if (
      !params ||
      !client ||
      !redirectUri ||
      !client.redirect_uris.some((registered) => redirectUriMatches(redirectUri, registered)) ||
      params.get("response_type") !== "code" ||
      params.get("code_challenge_method") !== "S256" ||
      !PKCE_CHALLENGE_RE.test(challenge) ||
      (requestedResource !== null && requestedResource !== resource) ||
      scope === undefined
    ) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }

    const browser = readCookie(req, cookieName) ?? randomToken();
    const flowId = store.startFlow(
      {
        clientId: client.client_id,
        redirectUri,
        codeChallenge: challenge,
        state,
        scope,
        resource,
      },
      browser,
    );
    if (!flowId) {
      res.status(503).json({ error: "temporarily_unavailable" });
      return;
    }

    res.cookie(cookieName, browser, {
      httpOnly: true,
      secure: secureCookie,
      sameSite: "lax",
      path: "/",
      maxAge: 5 * 60 * 1000,
    });
    const callbackOrigin = new URL(redirectUri).origin;
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader(
      "Content-Security-Policy",
      `default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${callbackOrigin}; frame-ancestors 'none'; base-uri 'none'`,
    );
    res.type("html").send(
      renderConsentPage({
        serviceName: options.serviceName,
        clientName: client.client_name ?? client.client_id,
        scopes: scope.split(" ").filter(Boolean),
        flowId,
      }),
    );
  });

  // OAuth 2.1 Authorization Endpoint (POST approval: browser flow OR loopback headless flow).
  router.post("/authorize", maybeLimit(30), formParser, async (req, res) => {
    const params = parseFormBody(req);
    if (!params) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }

    const credential = params.get("owner_token") ?? params.get("credential") ?? "";
    const flowId = params.get("flow");

    if (flowId !== null) {
      // Browser consent form submission.
      const browser = readCookie(req, cookieName);
      if (!browser || (req.headers.origin && req.headers.origin !== baseUrl.origin)) {
        res.status(403).type("text").send("Authorization refused");
        return;
      }

      const verified = await verifyCredential(credential);
      if (!verified) {
        res.status(403).type("text").send("Authorization refused");
        return;
      }

      const approved = store.approveFlow(flowId, browser, verified.subject, verified.generation);
      if (!approved) {
        res.status(403).type("text").send("Authorization expired");
        return;
      }

      const target = new URL(approved.redirectUri);
      target.searchParams.set("code", approved.code);
      target.searchParams.set("iss", issuer);
      if (approved.state !== null) target.searchParams.set("state", approved.state);

      res.redirect(303, target.href);
      return;
    }

    if (!allowHeadless) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }

    // Direct headless loopback authorization (no browser cookie, loopback redirect required).
    const clientId = params.get("client_id") ?? "";
    const client = lookupClient(clientId);
    const redirectUri = params.get("redirect_uri") ?? "";
    const challenge = params.get("code_challenge") ?? "";
    const state = params.get("state") ?? null;
    const requestedResource = params.get("resource");
    const scope = normalizeScopes(params.get("scope"));

    let redirectHost = "";
    try {
      redirectHost = new URL(redirectUri).hostname;
    } catch {
      redirectHost = "";
    }

    if (
      !client ||
      !redirectUri ||
      !isLoopbackHostname(redirectHost) ||
      !client.redirect_uris.some((registered) => redirectUriMatches(redirectUri, registered)) ||
      params.get("response_type") !== "code" ||
      params.get("code_challenge_method") !== "S256" ||
      !PKCE_CHALLENGE_RE.test(challenge) ||
      (requestedResource !== null && requestedResource !== resource) ||
      scope === undefined
    ) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }

    const verified = await verifyCredential(credential);
    if (!verified) {
      res.status(403).json({ error: "access_denied" });
      return;
    }

    const code = store.issueDirectCode(
      {
        clientId: client.client_id,
        redirectUri,
        codeChallenge: challenge,
        state,
        scope,
        resource,
      },
      verified.subject,
      verified.generation,
    );

    const target = new URL(redirectUri);
    target.searchParams.set("code", code);
    target.searchParams.set("iss", issuer);
    if (state !== null) target.searchParams.set("state", state);

    res.redirect(302, target.href);
  });

  // OAuth 2.1 Token Endpoint.
  router.options("/token", corsOpen, (_req, res) => {
    res.status(204).end();
  });
  router.post("/token", corsOpen, maybeLimit(30), formParser, (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    const params = parseFormBody(req);
    const clientId = params?.get("client_id") ?? "";
    const client = lookupClient(clientId);
    if (!params || !client || req.headers.authorization || params.has("client_secret")) {
      res.status(400).json({ error: "invalid_client" });
      return;
    }

    const requestedResource = params.get("resource") ?? undefined;
    if (requestedResource !== undefined && requestedResource !== resource) {
      res.status(400).json({ error: "invalid_target" });
      return;
    }

    const grantType = params.get("grant_type");
    if (grantType === "authorization_code") {
      const code = params.get("code") ?? "";
      const verifier = params.get("code_verifier") ?? "";
      const redirectUri = params.get("redirect_uri") ?? "";
      if (!code || !PKCE_VERIFIER_RE.test(verifier) || !redirectUri) {
        res.status(400).json({ error: "invalid_grant" });
        return;
      }

      const codeChallenge = createHash("sha256").update(verifier).digest("base64url");
      const tokens = store.exchangeCode(code, {
        clientId: client.client_id,
        redirectUri,
        codeChallenge,
        resource: requestedResource,
      });
      if (!tokens) {
        res.status(400).json({ error: "invalid_grant" });
        return;
      }

      res.json(tokens);
      return;
    }

    if (grantType === "refresh_token") {
      const refreshToken = params.get("refresh_token") ?? "";
      if (!refreshToken) {
        res.status(400).json({ error: "invalid_grant" });
        return;
      }

      const tokens = store.refreshGrant(
        refreshToken,
        client.client_id,
        params.get("scope"),
        requestedResource,
      );
      if (!tokens) {
        res.status(400).json({ error: "invalid_grant" });
        return;
      }

      res.json(tokens);
      return;
    }

    res.status(400).json({ error: "unsupported_grant_type" });
  });

  // RFC 7009 Token Revocation Endpoint.
  router.options("/revoke", corsOpen, (_req, res) => {
    res.status(204).end();
  });
  router.post("/revoke", corsOpen, maybeLimit(30), formParser, (req, res) => {
    const params = parseFormBody(req);
    const clientId = params?.get("client_id") ?? "";
    const client = lookupClient(clientId);
    const token = params?.get("token");
    if (!params || !client) {
      res.status(400).json({ error: "invalid_client" });
      return;
    }

    if (!token) {
      res.status(400).json({ error: "invalid_request" });
      return;
    }

    store.revokeToken(token, client.client_id);
    res.status(200).end();
  });

  const verifier: OAuthTokenVerifier = {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const grant = store.verifyAccessToken(token);
      if (!grant) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, "Invalid or expired access token");
      }

      return {
        token,
        clientId: grant.clientId,
        scopes: grant.scope.split(" ").filter(Boolean),
        expiresAt: grant.expiresAt,
        resource: new URL(grant.resource),
        extra: {
          authMethod: "oauth",
          subject: grant.subject,
          generation: grant.generation,
          chainId: grant.chainId,
        },
      };
    },
  };

  return {
    router,
    verifier,
    store,
    close: () => store.close(),
  };
}
