import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import type { AuthInfo, OAuthTokenVerifier } from "@modelcontextprotocol/server";
import express from "express";
import type { RequestHandler, Router } from "express";
import { createRemoteJWKSet, jwtVerify } from "jose";
import type { JWTVerifyGetKey } from "jose";

/** Raised when authentication cannot be completed because a dependency is unavailable. */
export class AuthUnavailableError extends Error {
  constructor(message = "Authentication service unavailable", options?: ErrorOptions) {
    super(message, options);
    this.name = "AuthUnavailableError";
  }
}

export interface ExternalJwtVerifierOptions {
  /** Exact `iss` identifier. A bare-origin URL object uses its origin without the root slash. */
  issuer: string | URL;
  /** Expected `aud` claim — typically the RFC 8707 MCP resource URL. */
  audience: string | string[];
  /** Remote JWKS URL. Omit only when supplying `getKey` directly (for tests or local keys). */
  jwksUri?: string | URL;
  /** Custom key resolver passed straight to `jose.jwtVerify` (overrides `jwksUri`). */
  getKey?: JWTVerifyGetKey;
  /** Allowed JWS algorithms. Defaults to `["RS256", "ES256", "EdDSA"]`. */
  algorithms?: string[];
  /** Scopes that every accepted token must carry. */
  requiredScopes?: string[];
  /** Clock skew tolerance in seconds. Defaults to `30`. */
  clockToleranceSeconds?: number;
  /** Resource URL attached to the returned `AuthInfo`. Defaults to first `audience`. */
  resource?: URL;
  /** Exact `sub` claim required on accepted tokens. */
  expectedSubject?: string;
  /** Require a non-empty `kid` protected header. Defaults to true for remote JWKS verifiers. */
  requireKid?: boolean;
}

export interface ResolveDevJwtAuthOptions {
  issuer: string | URL;
  publicBaseUrl: string | URL;
  expectedSubject?: string;
  requiredScopes?: string[];
  scopesSupported?: string[];
  envVar?: string;
  env?: NodeJS.ProcessEnv;
}

export interface DevJwtAuthConfig {
  mode: "external-jwt";
  issuer: string | URL;
  jwksUri: string;
  expectedSubject?: string;
  requiredScopes?: string[];
  scopesSupported?: string[];
  algorithms: ["EdDSA", "RS256"];
}

export interface ProtectedResourceMetadataOptions {
  /** Canonical MCP endpoint URL (RFC 8707 / RFC 9728 `resource`). */
  resourceUrl: URL;
  /** One or more authorization server issuer URLs. */
  authorizationServers: Array<string | URL>;
  scopesSupported?: string[];
  resourceName?: string;
  resourceDocumentation?: string | URL;
  logoUri?: string | URL;
}

/**
 * Tries `primary`, falling back to `fallback` ONLY when `primary` rejects the token as invalid.
 * Any non-InvalidToken error (such as a SQLite or network failure) propagates so callers answer
 * 5xx instead of disguising an outage as a 401.
 */
export function composeTokenVerifiers(
  primary: OAuthTokenVerifier,
  fallback: OAuthTokenVerifier,
): OAuthTokenVerifier {
  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      try {
        return await primary.verifyAccessToken(token);
      } catch (error) {
        if (!(error instanceof OAuthError && error.code === OAuthErrorCode.InvalidToken)) {
          throw error;
        }

        return fallback.verifyAccessToken(token);
      }
    },
  };
}

export function withExpectedSubject(
  verifier: OAuthTokenVerifier,
  expectedSubject: string,
): OAuthTokenVerifier {
  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      const auth = await verifier.verifyAccessToken(token);
      if (auth.extra?.subject !== expectedSubject) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, "Invalid or expired JWT access token");
      }

      return auth;
    },
  };
}

export function externalJwtIssuerIdentifier(issuer: string | URL): string {
  if (typeof issuer === "string") return issuer;

  return issuer.href === `${issuer.origin}/` ? issuer.origin : issuer.href;
}

function parseScopes(payload: Record<string, unknown>): string[] {
  if (typeof payload.scope === "string") {
    return payload.scope.split(/\s+/).filter(Boolean);
  }

  if (Array.isArray(payload.scp)) {
    return payload.scp.filter(
      (entry): entry is string => typeof entry === "string" && entry.length > 0,
    );
  }

  return [];
}

/**
 * Verifies bearer JWTs minted by an external OAuth 2.1 / OIDC issuer so an MCP server can run as
 * a pure stateless Resource Server without embedding an authorization server.
 */
export function createExternalJwtVerifier(options: ExternalJwtVerifierOptions): OAuthTokenVerifier {
  const baseKeyResolver =
    options.getKey ?? (options.jwksUri ? createRemoteJWKSet(new URL(options.jwksUri)) : undefined);
  if (!baseKeyResolver) {
    throw new Error("createExternalJwtVerifier requires either `jwksUri` or `getKey`.");
  }

  const issuer = externalJwtIssuerIdentifier(options.issuer);
  const algorithms = options.algorithms ?? ["RS256", "ES256", "EdDSA"];
  const requiredScopes = options.requiredScopes ?? [];
  const requireKid = options.requireKid ?? Boolean(options.jwksUri && !options.getKey);
  const keyResolver: JWTVerifyGetKey = requireKid
    ? (protectedHeader, token) => {
        if (typeof protectedHeader.kid !== "string" || protectedHeader.kid.length === 0) {
          throw new OAuthError(OAuthErrorCode.InvalidToken, "Invalid or expired JWT access token");
        }

        return baseKeyResolver(protectedHeader, token);
      }
    : baseKeyResolver;
  const expectedSubject = options.expectedSubject;
  const defaultAudience = Array.isArray(options.audience) ? options.audience[0] : options.audience;
  const resource =
    options.resource ??
    (defaultAudience && URL.canParse(defaultAudience) ? new URL(defaultAudience) : undefined);

  return {
    async verifyAccessToken(token: string): Promise<AuthInfo> {
      let verified;
      try {
        verified = await jwtVerify(token, keyResolver, {
          issuer,
          audience: options.audience,
          algorithms,
          clockTolerance: options.clockToleranceSeconds ?? 30,
        });
      } catch (error) {
        // Distinguish network/JWKS fetch failures from invalid or expired tokens.
        const name = error instanceof Error ? error.name : "";
        const isJoseTokenError =
          name.startsWith("JWT") ||
          name.startsWith("JWS") ||
          name === "JWKSNoMatchingKey" ||
          name === "JOSEAlgNotAllowed" ||
          name === "JOSENotSupported";
        if (!isJoseTokenError) {
          if (error instanceof OAuthError) throw error;

          throw new AuthUnavailableError("Authentication service unavailable", { cause: error });
        }

        throw new OAuthError(OAuthErrorCode.InvalidToken, "Invalid or expired JWT access token");
      }

      const payload = verified.payload as Record<string, unknown>;
      if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, "JWT access token missing exp claim");
      }

      if (
        expectedSubject !== undefined &&
        (typeof payload.sub !== "string" || payload.sub !== expectedSubject)
      ) {
        throw new OAuthError(OAuthErrorCode.InvalidToken, "Invalid or expired JWT access token");
      }

      const scopes = parseScopes(payload);
      if (requiredScopes.some((scope) => !scopes.includes(scope))) {
        throw new OAuthError(OAuthErrorCode.InsufficientScope, "Missing required scope");
      }

      const clientId =
        (typeof payload.azp === "string" && payload.azp) ||
        (typeof payload.client_id === "string" && payload.client_id) ||
        (typeof payload.sub === "string" && payload.sub) ||
        "jwt-client";

      return {
        token,
        clientId,
        scopes,
        expiresAt: typeof payload.exp === "number" ? payload.exp : undefined,
        resource,
        extra: {
          authMethod: "external-jwt",
          subject: typeof payload.sub === "string" ? payload.sub : undefined,
          claims: payload,
        },
      };
    },
  };
}

const LOOPBACK_AUTHORITY_RE = /^(127\.0\.0\.1|\[::1\]):([1-9]\d*)$/;

function isCanonicalLoopbackAuthority(authority: string): boolean {
  const match = LOOPBACK_AUTHORITY_RE.exec(authority);
  if (!match) return false;

  const port = Number(match[2]);

  return port >= 1 && port <= 65535;
}

function failDevPublicBaseUrl(reason: string): never {
  throw new Error(`resolveDevJwtAuth publicBaseUrl ${reason}`);
}

function validateDevPublicBaseUrl(value: string | URL): void {
  const raw = typeof value === "string" ? value : value.href;
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return failDevPublicBaseUrl("must be a valid http:// loopback origin");
  }

  if (parsed.protocol !== "http:") failDevPublicBaseUrl("must use http://");
  if (parsed.username || parsed.password) failDevPublicBaseUrl("must not include credentials");
  if (parsed.hostname !== "127.0.0.1" && parsed.hostname !== "[::1]") {
    failDevPublicBaseUrl("must use the numeric loopback host 127.0.0.1 or [::1]");
  }

  if (parsed.pathname !== "/") failDevPublicBaseUrl("must be an origin with a root path");
  if (parsed.search || parsed.hash) {
    failDevPublicBaseUrl("must not include a query string or fragment");
  }

  if (typeof value === "string") {
    const match = /^http:\/\/([^/?#]*)(.*)$/.exec(value);
    if (!match || !isCanonicalLoopbackAuthority(match[1] ?? "")) {
      return failDevPublicBaseUrl(
        "must be an http:// loopback origin with an explicit nonzero port and no credentials",
      );
    }

    const rest = match[2] ?? "";
    if (rest !== "" && rest !== "/") failDevPublicBaseUrl("must be an origin with a root path");
  } else {
    if (!parsed.port) failDevPublicBaseUrl("must include an explicit nonzero port");
    if (!isCanonicalLoopbackAuthority(parsed.host)) {
      failDevPublicBaseUrl("must be an http:// loopback origin with an explicit nonzero port");
    }
  }
}

function validateDevJwksUrl(raw: string, envVar: string): void {
  const fail = (reason: string): never => {
    throw new Error(`resolveDevJwtAuth ${envVar} ${reason}`);
  };

  if (!raw.startsWith("http://")) fail("must be an http:// loopback URL");
  const schemeEnd = "http://".length;
  const slash = raw.indexOf("/", schemeEnd);
  if (slash === -1) fail("must include an explicit port and path");
  const authority = raw.slice(schemeEnd, slash);
  if (!isCanonicalLoopbackAuthority(authority)) {
    fail("must use 127.0.0.1 or [::1] with an explicit nonzero port and no credentials");
  }

  const remainder = raw.slice(slash);
  if (remainder.includes("?") || remainder.includes("#")) {
    fail("must not include a query string or fragment");
  }

  if (!/^[A-Za-z0-9/_~.-]+$/.test(remainder)) {
    fail("must contain only URL-safe path characters");
  }

  if (
    remainder
      .slice(1)
      .split("/")
      .some((segment) => segment === "." || segment === "..")
  ) {
    fail("must not contain . or .. path segments");
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return fail("must be a valid URL");
  }

  if (parsed.protocol !== "http:" || parsed.username || parsed.password) {
    fail("must be an http:// loopback URL without credentials");
  }
}

/**
 * Reads `MCP_DEV_JWKS_URL` (or `options.envVar`) and returns an external-JWT auth config when set.
 * Only accepts an exact loopback HTTP origin and a numeric loopback JWKS URL so development
 * tokens can never be verified against a non-local issuer.
 */
export function resolveDevJwtAuth(options: ResolveDevJwtAuthOptions): DevJwtAuthConfig | undefined {
  const envVar = options.envVar ?? "MCP_DEV_JWKS_URL";
  const env = options.env ?? process.env;
  const jwksUri = env[envVar];
  if (jwksUri === undefined || jwksUri.trim() === "") return undefined;

  validateDevPublicBaseUrl(options.publicBaseUrl);
  validateDevJwksUrl(jwksUri, envVar);

  return {
    mode: "external-jwt",
    issuer: options.issuer,
    jwksUri,
    expectedSubject: options.expectedSubject,
    requiredScopes: options.requiredScopes,
    scopesSupported: options.scopesSupported,
    algorithms: ["EdDSA", "RS256"],
  };
}

/**
 * Strips ambiguous or malformed `Authorization` headers (such as duplicated headers that Node
 * concatenates) before the MCP SDK's `requireBearerAuth` runs.
 */
export const strictBearerHeaderMiddleware: RequestHandler = (req, _res, next) => {
  const headers = req.headersDistinct.authorization ?? [];
  if (headers.length !== 1 || !/^Bearer [A-Za-z0-9._~+/=-]+$/i.test(headers[0] ?? "")) {
    delete req.headers.authorization;
  }

  next();
};

const setOpenCors: RequestHandler = (_req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  next();
};

/**
 * Serves RFC 9728 Protected Resource Metadata at both `/.well-known/oauth-protected-resource` and
 * the path-qualified `/.well-known/oauth-protected-resource<resourcePath>` with CORS enabled.
 */
export function createProtectedResourceMetadataRouter(
  options: ProtectedResourceMetadataOptions,
): Router {
  const router = express.Router();
  const resourcePath = options.resourceUrl.pathname.replace(/\/+$/, "");
  const paths =
    resourcePath && resourcePath !== "/"
      ? [
          "/.well-known/oauth-protected-resource",
          `/.well-known/oauth-protected-resource${resourcePath}`,
        ]
      : ["/.well-known/oauth-protected-resource"];

  const document: Record<string, unknown> = {
    resource: options.resourceUrl.href,
    authorization_servers: options.authorizationServers.map((server) =>
      typeof server === "string" ? server : server.href,
    ),
    bearer_methods_supported: ["header"],
    ...(options.scopesSupported ? { scopes_supported: options.scopesSupported } : {}),
    ...(options.resourceName ? { resource_name: options.resourceName } : {}),
    ...(options.resourceDocumentation
      ? {
          resource_documentation:
            typeof options.resourceDocumentation === "string"
              ? options.resourceDocumentation
              : options.resourceDocumentation.href,
        }
      : {}),
    ...(options.logoUri
      ? { logo_uri: typeof options.logoUri === "string" ? options.logoUri : options.logoUri.href }
      : {}),
  };

  router.options(paths, setOpenCors, (_req, res) => {
    res.status(204).end();
  });

  router.get(paths, setOpenCors, (_req, res) => {
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.json(document);
  });

  return router;
}
