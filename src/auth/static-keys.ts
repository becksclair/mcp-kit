import { randomBytes, randomUUID } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { OAuthError, OAuthErrorCode } from "@modelcontextprotocol/server";
import type { AuthInfo, OAuthTokenVerifier } from "@modelcontextprotocol/server";
import { ensurePrivateSqlitePath, nowSeconds, sha256Hex } from "./grants.js";

export interface StaticKeyRecord {
  id: string;
  label: string;
  prefix: string;
  scopes: string[];
  createdAt: number;
  expiresAt: number | null;
  revokedAt: number | null;
  lastUsedAt: number | null;
}

export interface IssuedStaticKey {
  key: string;
  record: StaticKeyRecord;
}

interface KeyRow {
  id: string;
  label: string;
  prefix: string;
  scopes: string;
  created_at: number;
  expires_at: number | null;
  revoked_at: number | null;
  last_used_at: number | null;
}

/**
 * SQLite-backed store for long-lived static API keys (for local CLI tools or scripts that cannot
 * run interactive OAuth). Only SHA-256 digests are persisted.
 */
export class StaticKeyStore {
  private readonly db: DatabaseSync;

  constructor(dbPath: string) {
    ensurePrivateSqlitePath(dbPath);
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA busy_timeout = 1000;
      CREATE TABLE IF NOT EXISTS static_keys (
        id TEXT PRIMARY KEY,
        key_hash TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL,
        prefix TEXT NOT NULL,
        scopes TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER,
        revoked_at INTEGER,
        last_used_at INTEGER
      ) STRICT;
      CREATE INDEX IF NOT EXISTS static_keys_expires_idx ON static_keys(expires_at);
    `);
  }

  close(): void {
    this.db.close();
  }

  issueKey(options: {
    id?: string;
    label: string;
    scopes?: string[];
    ttlSeconds?: number;
    prefix?: string;
    now?: number;
  }): IssuedStaticKey {
    const now = options.now ?? nowSeconds();
    const tokenPrefix = options.prefix ?? "mcpk";
    const id = options.id === undefined ? randomUUID() : options.id;
    if (!id.trim()) {
      throw new RangeError("Static key id must be a non-empty string");
    }

    if (options.ttlSeconds !== undefined) {
      if (!Number.isFinite(options.ttlSeconds) || options.ttlSeconds <= 0) {
        throw new RangeError("Static key ttlSeconds must be a positive finite number");
      }
    }

    const secret = `${tokenPrefix}_${randomBytes(32).toString("base64url")}`;
    const scopes = options.scopes ?? [];
    const expiresAt = options.ttlSeconds !== undefined ? now + Math.ceil(options.ttlSeconds) : null;
    const displayPrefix = secret.slice(0, tokenPrefix.length + 9);

    this.db
      .prepare(
        `INSERT INTO static_keys (id, key_hash, label, prefix, scopes, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(id, sha256Hex(secret), options.label, displayPrefix, scopes.join(" "), now, expiresAt);

    return {
      key: secret,
      record: {
        id,
        label: options.label,
        prefix: displayPrefix,
        scopes,
        createdAt: now,
        expiresAt,
        revokedAt: null,
        lastUsedAt: null,
      },
    };
  }

  verifyKey(secret: string, now = nowSeconds()): StaticKeyRecord | undefined {
    const digest = sha256Hex(secret);
    const row = this.db
      .prepare(
        `SELECT id, label, prefix, scopes, created_at, expires_at, revoked_at, last_used_at
         FROM static_keys WHERE key_hash = ?`,
      )
      .get(digest) as KeyRow | undefined;
    if (!row || row.revoked_at !== null) return undefined;
    if (row.expires_at !== null && row.expires_at <= now) return undefined;

    const { changes } = this.db
      .prepare("UPDATE static_keys SET last_used_at = ? WHERE key_hash = ? AND revoked_at IS NULL")
      .run(now, digest);

    return changes ? this.toRecord({ ...row, last_used_at: now }) : undefined;
  }

  revokeKey(id: string, now = nowSeconds()): boolean {
    const changes = this.db
      .prepare("UPDATE static_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
      .run(now, id).changes;

    return Number(changes) > 0;
  }

  listKeys(): StaticKeyRecord[] {
    const rows = this.db
      .prepare(
        `SELECT id, label, prefix, scopes, created_at, expires_at, revoked_at, last_used_at
         FROM static_keys ORDER BY created_at DESC`,
      )
      .all() as unknown as KeyRow[];

    return rows.map((row) => this.toRecord(row));
  }

  cleanupExpired(now = nowSeconds()): number {
    const changes = this.db
      .prepare("DELETE FROM static_keys WHERE expires_at IS NOT NULL AND expires_at <= ?")
      .run(now).changes;

    return Number(changes);
  }

  private toRecord(row: KeyRow): StaticKeyRecord {
    return {
      id: row.id,
      label: row.label,
      prefix: row.prefix,
      scopes: row.scopes ? row.scopes.split(" ").filter(Boolean) : [],
      createdAt: row.created_at,
      expiresAt: row.expires_at,
      revokedAt: row.revoked_at,
      lastUsedAt: row.last_used_at,
    };
  }
}

export class StaticKeyVerifier implements OAuthTokenVerifier {
  constructor(
    private readonly store: StaticKeyStore,
    private readonly resource: URL,
  ) {}

  async verifyAccessToken(token: string): Promise<AuthInfo> {
    const record = this.store.verifyKey(token);
    if (!record) {
      throw new OAuthError(OAuthErrorCode.InvalidToken, "Invalid or expired static key");
    }

    return {
      token,
      clientId: `static-key:${record.id}`,
      scopes: record.scopes,
      // MCP SDK v2's `requireBearerAuth` requires a numeric future `expiresAt` even on non-expiring keys.
      expiresAt: record.expiresAt ?? nowSeconds() + 3600,
      resource: this.resource,
      extra: {
        authMethod: "static-key",
        keyId: record.id,
        label: record.label,
      },
    };
  }
}
