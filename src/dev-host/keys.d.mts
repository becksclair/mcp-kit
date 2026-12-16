export interface SigningKeyOptions {
  /** Exact `iss` claim placed in signed tokens. */
  issuer: string;
  /** Exact `sub` claim placed in signed tokens. */
  subject: string;
  /** Token lifetime in seconds (`exp - iat`). Defaults to 60. */
  ttlSeconds?: number;
  /** Optional key ID (`kid`). Defaults to a random UUID. */
  kid?: string;
}

export interface PublicJwk {
  readonly kty: "OKP";
  readonly crv: "Ed25519";
  readonly x: string;
  readonly kid: string;
  readonly alg: "EdDSA";
  readonly use: "sig";
}

export interface SigningKey {
  readonly kid: string;
  readonly jwks: { readonly keys: readonly PublicJwk[] };
  /** Signs a compact EdDSA JWT synchronously. `claims` may override standard fields for negative tests. */
  sign(
    audience: string,
    scopes: string | readonly string[],
    claims?: Readonly<Record<string, unknown>>,
  ): string;
}

export interface JwksServerOptions extends SigningKeyOptions {
  /** Loopback port on `127.0.0.1`. Defaults to an ephemeral port (`0`). */
  port?: number;
}

export interface JwksServer extends SigningKey {
  /** Loopback JWKS URL (`http://127.0.0.1:<port>/keys`). */
  readonly url: string;
  /** Stops the HTTP server and closes active connections. */
  close(): Promise<void>;
}

/**
 * Creates an in-memory Ed25519 key for local dev or test runs. The private key never leaves this
 * process; connectors verify tokens against the public JWK served from `/keys`.
 */
export function createSigningKey(options: SigningKeyOptions): SigningKey;

/**
 * Starts a loopback-only HTTP server serving an ephemeral Ed25519 JWKS at `GET /keys`, alongside
 * a synchronous `sign()` helper for minting matching JWTs in integration tests.
 */
export function startJwksServer(options: JwksServerOptions): Promise<JwksServer>;
