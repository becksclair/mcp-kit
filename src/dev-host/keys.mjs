// Ephemeral Ed25519 signing key and loopback JWKS server for local development and tests.
// Plain ESM with only Node built-ins so both `node --test` (with `--ignore-scripts`) and Bun
// can import it directly without a build step.
import { generateKeyPairSync, randomUUID, sign as cryptoSign } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";

const DEFAULT_TTL_SECONDS = 60;

function encodeBase64Url(value) {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

function validateSigningKeyOptions(options) {
  if (!options || typeof options.issuer !== "string" || !options.issuer)
    throw new TypeError("createSigningKey: issuer is required");
  if (typeof options.subject !== "string" || !options.subject)
    throw new TypeError("createSigningKey: subject is required");

  const ttl = options.ttlSeconds;
  if (ttl !== undefined && !(Number.isInteger(ttl) && ttl > 0))
    throw new TypeError("createSigningKey: ttlSeconds must be a positive integer");
  if (options.kid !== undefined && (typeof options.kid !== "string" || !options.kid))
    throw new TypeError("createSigningKey: kid must be a non-empty string");
}

/**
 * Creates an in-memory Ed25519 key for local dev or test runs. The private key never leaves this
 * process; connectors verify tokens against the public JWK served from `/keys`.
 */
export function createSigningKey(options) {
  validateSigningKeyOptions(options);

  const ttlSeconds = options.ttlSeconds ?? DEFAULT_TTL_SECONDS;
  const kid = options.kid ?? randomUUID();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const exported = publicKey.export({ format: "jwk" });
  const jwk = {
    kty: exported.kty,
    crv: exported.crv,
    x: exported.x,
    kid,
    alg: "EdDSA",
    use: "sig",
  };
  const header = encodeBase64Url({ alg: "EdDSA", kid, typ: "JWT" });

  return {
    kid,
    jwks: { keys: [jwk] },
    sign(audience, scopes, claims) {
      const now = Math.floor(Date.now() / 1000);
      const scope = Array.isArray(scopes) ? scopes.join(" ") : scopes;
      const payload = {
        iss: options.issuer,
        sub: options.subject,
        aud: audience,
        iat: now,
        exp: now + ttlSeconds,
        jti: randomUUID(),
        scope,
        ...claims,
      };
      const data = `${header}.${encodeBase64Url(payload)}`;
      const signature = cryptoSign(null, Buffer.from(data), privateKey).toString("base64url");

      return `${data}.${signature}`;
    },
  };
}

/**
 * Starts a loopback-only HTTP server serving an ephemeral Ed25519 JWKS at `GET /keys`, alongside
 * a synchronous `sign()` helper for minting matching JWTs in integration tests.
 */
export async function startJwksServer(options) {
  const port = options.port ?? 0;
  if (!Number.isInteger(port) || port < 0 || port > 65_535)
    throw new TypeError("startJwksServer: port must be an integer between 0 and 65535");

  const key = createSigningKey(options);
  const body = JSON.stringify(key.jwks);
  const server = createServer((req, res) => {
    const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
    if (pathname !== "/keys") {
      res.writeHead(404, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end('{"error":"not found"}');

      return;
    }

    if (req.method !== "GET") {
      res.writeHead(405, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end('{"error":"method not allowed"}');

      return;
    }

    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(body);
  });

  server.listen(port, "127.0.0.1");
  await once(server, "listening");

  const address = server.address();
  if (!address || typeof address === "string")
    throw new Error("startJwksServer: failed to determine bound address");

  let closing;

  return {
    kid: key.kid,
    jwks: key.jwks,
    url: `http://127.0.0.1:${address.port}/keys`,
    sign: key.sign,
    close() {
      closing ??= new Promise((resolve, reject) => {
        server.closeAllConnections();
        server.close((error) => {
          if (error) reject(error);
          else resolve();
        });
      });

      return closing;
    },
  };
}
