import { randomUUID } from "node:crypto";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import type { JWK } from "jose";

export interface SigningKey {
  jwks: { keys: JWK[] };
  sign(audience: string, scopes: readonly string[]): Promise<string>;
}

/**
 * Creates an in-memory Ed25519 key for one host run. The private key never leaves this process
 * and is discarded when the host closes; connectors fetch the public half from `/keys`.
 */
export async function createSigningKey(issuer: string, subject: string): Promise<SigningKey> {
  const { publicKey, privateKey } = await generateKeyPair("EdDSA", { crv: "Ed25519" });
  const kid = randomUUID();
  const jwk: JWK = { ...(await exportJWK(publicKey)), kid, alg: "EdDSA", use: "sig" };

  return {
    jwks: { keys: [jwk] },
    sign: (audience, scopes) =>
      new SignJWT({ scope: scopes.join(" ") })
        .setProtectedHeader({ alg: "EdDSA", kid, typ: "JWT" })
        .setIssuer(issuer)
        .setSubject(subject)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime("60s")
        .setJti(randomUUID())
        .sign(privateKey),
  };
}
