import { createHash, randomBytes } from "node:crypto";
import { chmodSync, lstatSync, mkdirSync, openSync, closeSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";

export const DEFAULT_FLOW_TTL_SECS = 5 * 60;
export const DEFAULT_CODE_TTL_SECS = 60;
export const DEFAULT_ACCESS_TTL_SECS = 60 * 60;
export const DEFAULT_REFRESH_TTL_SECS = 30 * 24 * 60 * 60;
export const CLIENT_EVICTION_MIN_AGE_SECS = 10 * 60;

export const nowSeconds = (): number => Math.floor(Date.now() / 1000);
export const randomToken = (): string => randomBytes(32).toString("base64url");
export const sha256Hex = (value: string): string =>
  createHash("sha256").update(value).digest("hex");

export interface RegisteredClient {
  client_id: string;
  client_id_issued_at: number;
  client_name?: string;
  redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  token_endpoint_auth_method: "none";
  scope?: string;
}

export interface PendingFlowInput {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string | null;
  scope: string;
  resource: string;
}

export interface IssuedTokens {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  token_type: "Bearer";
  scope: string;
}

export interface VerifiedAccessGrant {
  chainId: string;
  clientId: string;
  subject: string;
  generation: string;
  scope: string;
  resource: string;
  expiresAt: number;
}

export interface OAuthGrantsStoreOptions {
  /** SQLite file path, or `":memory:"` for ephemeral/test stores. */
  dbPath: string;
  /** Canonical protected MCP resource URL bound to this state store. */
  resource: string;
  flowTtlSeconds?: number;
  codeTtlSeconds?: number;
  accessTokenTtlSeconds?: number;
  refreshTokenTtlSeconds?: number;
  maxPendingFlows?: number;
}

interface FlowRow {
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  state: string | null;
  scope: string;
  resource: string;
}

interface GrantRow {
  code_hash: string;
  chain_id: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  subject: string;
  generation: string;
  scope: string;
  resource: string;
  code_expiry: number;
  expiry: number;
  spent: number;
}

interface TokenGrantRow extends GrantRow {
  token_kind: "access" | "refresh";
  token_scope: string;
  token_expiry: number;
  token_used: number;
}

/**
 * Ensures the SQLite database lives in a `0o700` directory and a `0o600` regular file owned by
 * the current process user.
 */
export function ensurePrivateSqlitePath(dbPath: string): void {
  if (dbPath === ":memory:") return;

  const dir = dirname(dbPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const dirStat = lstatSync(dir);
  if (!dirStat.isDirectory()) {
    throw new Error(`State directory path is not a directory: ${dir}`);
  }

  if ((dirStat.mode & 0o077) !== 0) {
    chmodSync(dir, 0o700);
  }

  try {
    const fd = openSync(dbPath, "ax", 0o600);
    closeSync(fd);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
  }

  const fileStat = lstatSync(dbPath);
  if (!fileStat.isFile() || fileStat.nlink !== 1) {
    throw new Error(`State database must be a regular, non-hardlinked file: ${dbPath}`);
  }

  if ((fileStat.mode & 0o077) !== 0) {
    chmodSync(dbPath, 0o600);
  }
}

/**
 * SQLite-backed OAuth 2.1 state store using Node's built-in `node:sqlite`.
 *
 * Security invariants:
 * - Flows, authorization codes, access tokens, and refresh tokens are stored only as SHA-256 digests.
 * - Replaying a spent authorization code or a rotated refresh token revokes the entire grant chain
 *   via `ON DELETE CASCADE` (RFC 9700).
 * - Dynamic clients are bounded with oldest-unused eviction after `CLIENT_EVICTION_MIN_AGE_SECS`.
 */
export class OAuthGrantsStore {
  private readonly db: DatabaseSync;
  private readonly flowTtl: number;
  private readonly codeTtl: number;
  private readonly accessTtl: number;
  private readonly refreshTtl: number;
  private readonly maxPendingFlows: number;

  constructor(options: OAuthGrantsStoreOptions) {
    ensurePrivateSqlitePath(options.dbPath);

    this.flowTtl = options.flowTtlSeconds ?? DEFAULT_FLOW_TTL_SECS;
    this.codeTtl = options.codeTtlSeconds ?? DEFAULT_CODE_TTL_SECS;
    this.accessTtl = options.accessTokenTtlSeconds ?? DEFAULT_ACCESS_TTL_SECS;
    this.refreshTtl = options.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TTL_SECS;
    this.maxPendingFlows = options.maxPendingFlows ?? 128;

    this.db = new DatabaseSync(options.dbPath);
    try {
      this.db.exec(`
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 1000;
        CREATE TABLE IF NOT EXISTS metadata (resource TEXT PRIMARY KEY) STRICT;
        CREATE TABLE IF NOT EXISTS clients (
          client_id TEXT PRIMARY KEY,
          client_json TEXT NOT NULL,
          created_at INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS flows (
          id_hash TEXT PRIMARY KEY,
          browser_hash TEXT NOT NULL,
          client_id TEXT NOT NULL,
          redirect_uri TEXT NOT NULL,
          code_challenge TEXT NOT NULL,
          state TEXT,
          scope TEXT NOT NULL,
          resource TEXT NOT NULL,
          expiry INTEGER NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS grants (
          code_hash TEXT PRIMARY KEY,
          chain_id TEXT NOT NULL,
          client_id TEXT NOT NULL,
          redirect_uri TEXT NOT NULL,
          code_challenge TEXT NOT NULL,
          subject TEXT NOT NULL,
          generation TEXT NOT NULL,
          scope TEXT NOT NULL,
          resource TEXT NOT NULL,
          code_expiry INTEGER NOT NULL,
          expiry INTEGER NOT NULL,
          spent INTEGER NOT NULL DEFAULT 0
        ) STRICT;
        CREATE INDEX IF NOT EXISTS grants_chain_idx ON grants(chain_id);
        CREATE TABLE IF NOT EXISTS tokens (
          digest TEXT PRIMARY KEY,
          grant_code TEXT NOT NULL REFERENCES grants(code_hash) ON DELETE CASCADE,
          kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh')),
          scope TEXT NOT NULL,
          expiry INTEGER NOT NULL,
          used INTEGER NOT NULL DEFAULT 0
        ) STRICT;
        CREATE INDEX IF NOT EXISTS tokens_grant_idx ON tokens(grant_code);
        CREATE INDEX IF NOT EXISTS tokens_expiry_idx ON tokens(expiry);
      `);

      this.transaction(() => {
        const rows = this.db.prepare("SELECT resource FROM metadata").all() as Array<{
          resource: string;
        }>;
        if (rows.length === 0) {
          this.db.prepare("INSERT INTO metadata (resource) VALUES (?)").run(options.resource);
        } else if (rows.length !== 1 || rows[0]?.resource !== options.resource) {
          throw new Error(
            `OAuth state resource mismatch: expected ${options.resource}, found ${rows[0]?.resource}`,
          );
        }
      });
    } catch (error) {
      this.db.close();
      throw error;
    }
  }

  close(): void {
    this.db.close();
  }

  private transaction<T>(body: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = body();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  getClient(clientId: string): RegisteredClient | undefined {
    const row = this.db
      .prepare("SELECT client_json FROM clients WHERE client_id = ?")
      .get(clientId) as { client_json: string } | undefined;
    if (!row) return undefined;

    return JSON.parse(row.client_json) as RegisteredClient;
  }

  registerClientIfBelowLimit(
    client: RegisteredClient,
    maxClients: number,
    now = nowSeconds(),
  ): boolean {
    return this.transaction(() => {
      const existing = this.db
        .prepare("SELECT 1 FROM clients WHERE client_id = ?")
        .get(client.client_id);
      if (!existing) {
        const count = (
          this.db.prepare("SELECT count(*) AS count FROM clients").get() as { count: number }
        ).count;
        if (count >= maxClients) {
          const evicted = this.db
            .prepare(`
              DELETE FROM clients WHERE client_id = (
                SELECT c.client_id FROM clients c
                WHERE c.created_at <= ?
                  AND NOT EXISTS (
                    SELECT 1 FROM grants g
                    WHERE g.client_id = c.client_id AND g.expiry > ?
                  )
                ORDER BY c.created_at ASC
                LIMIT 1
              )
            `)
            .run(now - CLIENT_EVICTION_MIN_AGE_SECS, now).changes;
          if (evicted === 0) return false;
        }
      }

      this.db
        .prepare(
          `INSERT INTO clients (client_id, client_json, created_at) VALUES (?, ?, ?)
           ON CONFLICT(client_id) DO UPDATE SET client_json = excluded.client_json`,
        )
        .run(client.client_id, JSON.stringify(client), now);

      return true;
    });
  }

  startFlow(flow: PendingFlowInput, browserCookie: string, now = nowSeconds()): string | undefined {
    return this.transaction(() => {
      this.cleanupExpiredLocked(now);
      const count = (
        this.db.prepare("SELECT count(*) AS count FROM flows").get() as { count: number }
      ).count;
      if (count >= this.maxPendingFlows) return undefined;

      const id = randomToken();
      this.db
        .prepare(
          `INSERT INTO flows (id_hash, browser_hash, client_id, redirect_uri, code_challenge, state, scope, resource, expiry)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          sha256Hex(id),
          sha256Hex(browserCookie),
          flow.clientId,
          flow.redirectUri,
          flow.codeChallenge,
          flow.state,
          flow.scope,
          flow.resource,
          now + this.flowTtl,
        );

      return id;
    });
  }

  approveFlow(
    flowId: string,
    browserCookie: string,
    subject: string,
    generation: string,
    now = nowSeconds(),
  ): { code: string; redirectUri: string; state: string | null } | undefined {
    return this.transaction(() => {
      const flow = this.db
        .prepare(
          "DELETE FROM flows WHERE id_hash = ? AND browser_hash = ? AND expiry > ? RETURNING client_id, redirect_uri, code_challenge, state, scope, resource",
        )
        .get(sha256Hex(flowId), sha256Hex(browserCookie), now) as FlowRow | undefined;
      if (!flow) return undefined;

      const code = this.insertGrantLocked(
        {
          clientId: flow.client_id,
          redirectUri: flow.redirect_uri,
          codeChallenge: flow.code_challenge,
          state: flow.state,
          scope: flow.scope,
          resource: flow.resource,
        },
        subject,
        generation,
        now,
      );

      return { code, redirectUri: flow.redirect_uri, state: flow.state };
    });
  }

  /** Issues an authorization code directly without a browser flow (used for loopback headless auth). */
  issueDirectCode(
    flow: PendingFlowInput,
    subject: string,
    generation: string,
    now = nowSeconds(),
  ): string {
    return this.transaction(() => {
      this.cleanupExpiredLocked(now);
      return this.insertGrantLocked(flow, subject, generation, now);
    });
  }

  private insertGrantLocked(
    flow: PendingFlowInput,
    subject: string,
    generation: string,
    now: number,
  ): string {
    const code = randomToken();
    const chainId = randomToken();
    this.db
      .prepare(
        `INSERT INTO grants (code_hash, chain_id, client_id, redirect_uri, code_challenge, subject, generation, scope, resource, code_expiry, expiry)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        sha256Hex(code),
        chainId,
        flow.clientId,
        flow.redirectUri,
        flow.codeChallenge,
        subject,
        generation,
        flow.scope,
        flow.resource,
        now + this.codeTtl,
        now + this.refreshTtl,
      );

    return code;
  }

  private issueTokenPairLocked(grant: GrantRow, now: number, scope: string): IssuedTokens {
    const accessToken = randomToken();
    const refreshToken = randomToken();
    const expiresIn = Math.max(1, Math.min(this.accessTtl, grant.expiry - now));
    const insert = this.db.prepare(
      "INSERT INTO tokens (digest, grant_code, kind, scope, expiry) VALUES (?, ?, ?, ?, ?)",
    );
    insert.run(sha256Hex(accessToken), grant.code_hash, "access", scope, now + expiresIn);
    insert.run(sha256Hex(refreshToken), grant.code_hash, "refresh", grant.scope, grant.expiry);

    return {
      access_token: accessToken,
      refresh_token: refreshToken,
      expires_in: expiresIn,
      token_type: "Bearer",
      scope,
    };
  }

  exchangeCode(
    code: string,
    binding: { clientId: string; redirectUri: string; codeChallenge: string; resource?: string },
    now = nowSeconds(),
  ): IssuedTokens | undefined {
    return this.transaction(() => {
      const grant = this.db
        .prepare("SELECT * FROM grants WHERE code_hash = ?")
        .get(sha256Hex(code)) as GrantRow | undefined;
      if (
        !grant ||
        grant.client_id !== binding.clientId ||
        grant.redirect_uri !== binding.redirectUri ||
        grant.code_challenge !== binding.codeChallenge ||
        (binding.resource !== undefined && grant.resource !== binding.resource) ||
        grant.expiry <= now
      ) {
        return undefined;
      }

      if (grant.spent === 1) {
        // Authorization code replay: revoke the entire grant chain.
        this.db.prepare("DELETE FROM grants WHERE code_hash = ?").run(grant.code_hash);
        return undefined;
      }

      if (grant.code_expiry <= now) return undefined;

      this.db.prepare("UPDATE grants SET spent = 1 WHERE code_hash = ?").run(grant.code_hash);

      return this.issueTokenPairLocked(grant, now, grant.scope);
    });
  }

  refreshGrant(
    refreshToken: string,
    clientId: string,
    requestedScope: string | null,
    resource?: string,
    now = nowSeconds(),
  ): IssuedTokens | undefined {
    return this.transaction(() => {
      const id = sha256Hex(refreshToken);
      const row = this.lookupTokenLocked(id);
      if (
        !row ||
        row.token_kind !== "refresh" ||
        row.client_id !== clientId ||
        (resource !== undefined && row.resource !== resource) ||
        row.token_expiry <= now ||
        row.expiry <= now
      ) {
        return undefined;
      }

      if (row.token_used === 1) {
        // Refresh token replay: revoke the entire grant chain (RFC 9700).
        this.db.prepare("DELETE FROM grants WHERE code_hash = ?").run(row.code_hash);
        return undefined;
      }

      const granted = row.scope.split(" ").filter(Boolean);
      // Allow `offline_access` on refresh requests even if omitted at initial authorize (Codex compat).
      const requested =
        requestedScope
          ?.split(" ")
          .filter(Boolean)
          .filter((scope) => scope !== "offline_access" || granted.includes(scope)) ?? null;
      if (requested !== null && !requested.every((scope) => granted.includes(scope))) {
        return undefined;
      }

      const nextExpiry = now + this.refreshTtl;
      this.db.prepare("UPDATE tokens SET used = 1 WHERE digest = ?").run(id);
      this.db
        .prepare("UPDATE grants SET expiry = ? WHERE code_hash = ?")
        .run(nextExpiry, row.code_hash);

      const updatedGrant: GrantRow = { ...row, expiry: nextExpiry };
      const effectiveScope = requested && requested.length > 0 ? requested.join(" ") : row.scope;

      return this.issueTokenPairLocked(updatedGrant, now, effectiveScope);
    });
  }

  verifyAccessToken(token: string, now = nowSeconds()): VerifiedAccessGrant | undefined {
    const row = this.lookupTokenLocked(sha256Hex(token));
    if (!row || row.token_kind !== "access" || row.token_expiry <= now || row.expiry <= now) {
      return undefined;
    }

    return {
      chainId: row.chain_id,
      clientId: row.client_id,
      subject: row.subject,
      generation: row.generation,
      scope: row.token_scope,
      resource: row.resource,
      expiresAt: row.token_expiry,
    };
  }

  revokeToken(token: string, clientId?: string): boolean {
    return this.transaction(() => {
      const row = this.lookupTokenLocked(sha256Hex(token));
      if (!row || (clientId !== undefined && row.client_id !== clientId)) return false;

      const changes = this.db
        .prepare("DELETE FROM grants WHERE code_hash = ?")
        .run(row.code_hash).changes;

      return Number(changes) > 0;
    });
  }

  revokeChain(chainId: string): boolean {
    const changes = this.db.prepare("DELETE FROM grants WHERE chain_id = ?").run(chainId).changes;

    return Number(changes) > 0;
  }

  /** Removes grants whose `(subject, generation)` binding is not in `keep`. */
  retainBindings(keep: ReadonlySet<string>): number {
    return this.transaction(() => {
      const rows = this.db
        .prepare("SELECT DISTINCT subject, generation FROM grants")
        .all() as Array<{ subject: string; generation: string }>;
      const drop = this.db.prepare("DELETE FROM grants WHERE subject = ? AND generation = ?");
      let deleted = 0;

      for (const { subject, generation } of rows) {
        if (!keep.has(`${subject}\0${generation}`)) {
          deleted += Number(drop.run(subject, generation).changes);
        }
      }

      return deleted;
    });
  }

  cleanupExpired(now = nowSeconds()): number {
    return this.transaction(() => this.cleanupExpiredLocked(now));
  }

  private cleanupExpiredLocked(now: number): number {
    let total = 0;
    total += Number(this.db.prepare("DELETE FROM flows WHERE expiry <= ?").run(now).changes);
    total += Number(
      this.db
        .prepare("DELETE FROM grants WHERE expiry <= ? OR (spent = 0 AND code_expiry <= ?)")
        .run(now, now).changes,
    );
    total += Number(
      this.db.prepare("DELETE FROM tokens WHERE kind = 'access' AND expiry <= ?").run(now).changes,
    );

    return total;
  }

  private lookupTokenLocked(digest: string): TokenGrantRow | undefined {
    return this.db
      .prepare(`
        SELECT
          g.*,
          t.kind AS token_kind,
          t.scope AS token_scope,
          t.expiry AS token_expiry,
          t.used AS token_used
        FROM tokens t
        JOIN grants g ON g.code_hash = t.grant_code
        WHERE t.digest = ?
      `)
      .get(digest) as TokenGrantRow | undefined;
  }
}
