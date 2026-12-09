import { createHash, randomBytes } from "node:crypto";
import { lstat, mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname, join } from "node:path";
import { isLoopbackHostname } from "./auth/oauth.js";

export interface HeadlessOAuthTokens {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  scope?: string;
}

export interface HeadlessOAuthClient {
  client_id: string;
  redirect_uris?: string[];
  [key: string]: unknown;
}

export interface HeadlessOAuthMetadata {
  issuer?: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  scopes_supported?: string[];
  [key: string]: unknown;
}

export interface HeadlessOAuthBundle {
  resource: string;
  metadata: HeadlessOAuthMetadata;
  client: HeadlessOAuthClient;
  tokens: HeadlessOAuthTokens;
  minted_at: string;
}

export interface MintHeadlessOAuthOptions {
  baseUrl: string;
  ownerToken: string;
  clientName?: string;
  redirectUri?: string;
  mcpPath?: string;
  fetchImpl?: typeof fetch;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

function requireString(object: Record<string, unknown>, key: string, context: string): string {
  const value = object[key];
  if (typeof value !== "string" || !value) {
    throw new Error(`${context} missing string field "${key}"`);
  }

  return value;
}

async function fetchJson(
  fetchImpl: typeof fetch,
  url: string,
  init?: RequestInit,
): Promise<Record<string, unknown>> {
  const response = await fetchImpl(url, init);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from ${url}`);
  }

  const parsed = asRecord(await response.json());
  if (!parsed) throw new Error(`Expected JSON object from ${url}`);

  return parsed;
}

function generatePkce(): { verifier: string; challenge: string; state: string } {
  const verifier = randomBytes(32).toString("base64url");
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const state = randomBytes(16).toString("base64url");

  return { verifier, challenge, state };
}

function trustedUrl(value: string, label: string, expectedOrigin?: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error(`${label} is not a valid URL`);
  }

  if (parsed.username || parsed.password || parsed.hash) {
    throw new Error(`${label} must not contain credentials or a fragment`);
  }

  const loopback = isLoopbackHostname(parsed.hostname);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && loopback)) {
    throw new Error(`${label} must use HTTPS (or loopback HTTP)`);
  }

  if (expectedOrigin && parsed.origin !== expectedOrigin) {
    throw new Error(`${label} origin ${parsed.origin} does not match ${expectedOrigin}`);
  }

  return parsed;
}

function normalizedBaseUrl(value: string): URL {
  const parsed = trustedUrl(value, "OAuth base URL");
  if (parsed.search) throw new Error("OAuth base URL must not contain a query string");

  return parsed;
}

function loopbackRedirect(value: string): URL {
  const parsed = trustedUrl(value, "OAuth redirect URI");
  if (!isLoopbackHostname(parsed.hostname)) {
    throw new Error("OAuth redirect URI must be loopback");
  }

  return parsed;
}

/**
 * Verifies that a Hermes `config.yaml` / `config.json` does not have a conflicting static header
 * or missing OAuth block for `serverName` before overwriting its token files.
 */
export async function assertHermesOAuthConfigCompatible(
  hermesHome: string,
  serverName: string,
): Promise<void> {
  const configPath = join(hermesHome, "config.json");
  let raw: string;
  try {
    raw = await readFile(configPath, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;

    throw error;
  }

  const config = asRecord(JSON.parse(raw));
  const servers = asRecord(config?.mcp_servers);
  const entry = asRecord(servers?.[serverName]);
  if (!entry) return;

  const headers = asRecord(entry.headers);
  if (headers && Object.keys(headers).some((key) => key.toLowerCase() === "authorization")) {
    throw new Error(
      `Hermes config for "${serverName}" sets a static Authorization header; remove it before writing OAuth files`,
    );
  }
}

/**
 * Runs a full headless OAuth 2.1 + DCR + PKCE S256 mint against a single-owner MCP server using
 * a loopback redirect URI, returning the tokens, registered client, and discovered metadata.
 */
export async function mintHeadlessOAuth(
  options: MintHeadlessOAuthOptions,
): Promise<HeadlessOAuthBundle> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const base = normalizedBaseUrl(options.baseUrl);
  const baseUrl = base.href.replace(/\/$/, "");
  const mcpPath = options.mcpPath ?? "/mcp";
  const redirect = loopbackRedirect(options.redirectUri ?? "http://127.0.0.1:19877/callback");
  const redirectUri = redirect.href;

  const metadata = (await fetchJson(
    fetchImpl,
    `${baseUrl}/.well-known/oauth-authorization-server`,
  )) as HeadlessOAuthMetadata;
  const protectedResource = await fetchJson(
    fetchImpl,
    `${baseUrl}/.well-known/oauth-protected-resource${mcpPath}`,
  );

  const authorizationEndpoint = trustedUrl(
    requireString(metadata, "authorization_endpoint", "OAuth metadata"),
    "OAuth authorization endpoint",
    base.origin,
  ).href;
  const tokenEndpoint = trustedUrl(
    requireString(metadata, "token_endpoint", "OAuth metadata"),
    "OAuth token endpoint",
    base.origin,
  ).href;
  const registrationEndpoint = trustedUrl(
    requireString(metadata, "registration_endpoint", "OAuth metadata"),
    "OAuth registration endpoint",
    base.origin,
  ).href;

  if (typeof metadata.issuer === "string") {
    trustedUrl(metadata.issuer, "OAuth issuer", base.origin);
  }

  const resourceUrl = trustedUrl(
    requireString(protectedResource, "resource", "protected-resource metadata"),
    "OAuth protected resource",
    base.origin,
  );
  const expectedResource = new URL(`${baseUrl}${mcpPath}`).href;
  if (resourceUrl.href !== expectedResource) {
    throw new Error(`OAuth protected resource must be ${expectedResource}`);
  }

  const resource = resourceUrl.href;
  const scopes = Array.isArray(metadata.scopes_supported)
    ? metadata.scopes_supported.filter((scope): scope is string => typeof scope === "string")
    : [];

  const client = (await fetchJson(fetchImpl, registrationEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client_name: options.clientName ?? "Headless MCP client",
      redirect_uris: [redirectUri],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      ...(scopes.length ? { scope: scopes.join(" ") } : {}),
    }),
  })) as HeadlessOAuthClient;
  const clientId = requireString(client, "client_id", "registration response");

  const pair = generatePkce();
  const authorization = await fetchImpl(authorizationEndpoint, {
    method: "POST",
    redirect: "manual",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      response_type: "code",
      client_id: clientId,
      redirect_uri: redirectUri,
      code_challenge: pair.challenge,
      code_challenge_method: "S256",
      scope: scopes.join(" "),
      state: pair.state,
      resource,
      owner_token: options.ownerToken,
    }),
  });
  if (authorization.status !== 302 && authorization.status !== 303) {
    throw new Error(
      `OAuth authorization returned HTTP ${authorization.status}; owner password may be invalid`,
    );
  }

  const location = authorization.headers.get("location");
  if (!location) throw new Error("OAuth authorization redirect had no Location header");

  const callback = new URL(location);
  if (callback.origin !== redirect.origin || callback.pathname !== redirect.pathname) {
    throw new Error("OAuth authorization redirect did not target the registered loopback URI");
  }

  if (callback.searchParams.get("state") !== pair.state) {
    throw new Error("OAuth authorization state mismatch");
  }

  const code = callback.searchParams.get("code");
  if (!code) throw new Error("OAuth authorization redirect had no code");

  const tokens = (await fetchJson(fetchImpl, tokenEndpoint, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: pair.verifier,
      resource,
    }),
  })) as unknown as HeadlessOAuthTokens;
  requireString(tokens as unknown as Record<string, unknown>, "access_token", "token response");
  requireString(tokens as unknown as Record<string, unknown>, "refresh_token", "token response");
  if (!Number.isFinite(tokens.expires_in)) throw new Error("token response missing expires_in");

  return { resource, metadata, client, tokens, minted_at: new Date().toISOString() };
}

async function stageSecretJson(path: string, value: unknown): Promise<string> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  let handle: Awaited<ReturnType<typeof open>> | undefined;

  try {
    const payload = `${JSON.stringify(value, null, 2)}\n`;
    handle = await open(temporary, "wx", 0o600);
    await handle.writeFile(payload, "utf8");
    await handle.sync();
    await handle.close();
    return temporary;
  } catch (error) {
    await handle?.close().catch(() => undefined);
    await rm(temporary, { force: true }).catch(() => undefined);
    throw error;
  }
}

async function atomicSecretSet(entries: Array<{ path: string; value: unknown }>): Promise<void> {
  const existing = new Set<string>();
  for (const entry of entries) {
    try {
      const info = await lstat(entry.path);
      if (!info.isFile()) {
        throw new Error(`Credential destination is not a regular file: ${entry.path}`);
      }

      existing.add(entry.path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }

  const staged: Array<{ path: string; temporary: string }> = [];
  try {
    for (const entry of entries) {
      staged.push({ path: entry.path, temporary: await stageSecretJson(entry.path, entry.value) });
    }
  } catch (error) {
    await Promise.allSettled(staged.map(({ temporary }) => rm(temporary, { force: true })));
    throw error;
  }

  const backups: Array<{ path: string; backup: string }> = [];
  const published: string[] = [];
  try {
    for (const { path } of staged) {
      if (!existing.has(path)) continue;

      const backup = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.bak`;
      await rename(path, backup);
      backups.push({ path, backup });
    }

    for (const { path, temporary } of staged) {
      await rename(temporary, path);
      published.push(path);
    }
  } catch (error) {
    await Promise.allSettled(published.toReversed().map((path) => rm(path, { force: true })));
    for (const { path, backup } of backups.toReversed()) {
      await rename(backup, path).catch(() => undefined);
    }

    await Promise.allSettled(staged.map(({ temporary }) => rm(temporary, { force: true })));
    throw error;
  }

  await Promise.all(backups.map(({ backup }) => rm(backup, { force: true })));
}

export async function writeOAuthBundle(path: string, bundle: HeadlessOAuthBundle): Promise<void> {
  await atomicSecretSet([{ path, value: bundle }]);
}

export function safeServerName(serverName: string): string {
  const normalized = serverName.replace(/[^\p{L}\p{N}_-]/gu, "_").replace(/^_+|_+$/g, "");

  return Array.from(normalized).slice(0, 128).join("") || "default";
}

export async function writeHermesOAuthFiles(
  hermesHome: string,
  serverName: string,
  bundle: HeadlessOAuthBundle,
  nowMs = Date.now(),
): Promise<string[]> {
  const safe = safeServerName(serverName);
  const tokenDir = join(hermesHome, "mcp-tokens");
  const tokenPath = join(tokenDir, `${safe}.json`);
  const clientPath = join(tokenDir, `${safe}.client.json`);
  const metadataPath = join(tokenDir, `${safe}.meta.json`);

  await atomicSecretSet([
    {
      path: tokenPath,
      value: { ...bundle.tokens, expires_at: Math.floor(nowMs / 1000) + bundle.tokens.expires_in },
    },
    { path: clientPath, value: bundle.client },
    { path: metadataPath, value: bundle.metadata },
  ]);

  return [tokenPath, clientPath, metadataPath];
}
