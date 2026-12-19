import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { startDevHost } from "../src/dev-host/index.ts";
import { flattenProperty } from "../src/dev-host/page/schema.ts";
import type { DevHost } from "../src/dev-host/index.ts";
import { startFixture } from "./fixtures/dev-host/spawn.ts";
import type { Fixture } from "./fixtures/dev-host/spawn.ts";

const ISSUER = "https://issuer.example.test";

let host: DevHost;
let fixture: Fixture;

async function api(
  method: string,
  params: Record<string, unknown>,
  scopes: string[],
  target: DevHost = host,
) {
  const response = await fetch(new URL("api/mcp", target.url), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method, params, scopes }),
  });

  return { status: response.status, body: (await response.json()) as Record<string, any> };
}

beforeAll(async () => {
  host = await startDevHost({ issuer: ISSUER, subject: "dev-user", scopes: ["read", "write"] });
  fixture = await startFixture(host.jwksUrl);
  await host.connect(fixture.mcpUrl);
});

afterAll(async () => {
  await host.close();
  fixture.stop();
});

describe("dev host", () => {
  test("binds 127.0.0.1 with a real port and serves the JWKS at /keys", async () => {
    expect(host.url).toMatch(/^http:\/\/127\.0\.0\.1:[1-9]\d*\/$/);
    expect(host.jwksUrl).toBe(`${host.url}keys`);
    expect(new URL(host.jwksUrl).port).not.toBe("0");

    const jwks = (await (await fetch(host.jwksUrl)).json()) as { keys: Record<string, string>[] };

    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toMatchObject({ kty: "OKP", crv: "Ed25519", alg: "EdDSA", use: "sig" });
    expect(jwks.keys[0]).not.toHaveProperty("d");
  });

  test("signs each call for the configured issuer, subject, exact MCP URL and checked scopes", async () => {
    const { body } = await api("tools/call", { name: "whoami", arguments: {} }, ["read"]);
    const claims = body.result.structuredContent.claims;

    expect(claims).toMatchObject({
      iss: ISSUER,
      sub: "dev-user",
      aud: fixture.mcpUrl,
      scope: "read",
    });
    expect(claims.exp - claims.iat).toBe(60);
    expect(JSON.stringify(body)).not.toMatch(/eyJ[\w-]+\.eyJ/);

    const again = await api("tools/call", { name: "whoami", arguments: {} }, ["read", "write"]);

    expect(again.body.result.structuredContent.claims.scope).toBe("read write");
    expect(again.body.result.structuredContent.claims.jti).not.toBe(claims.jti);
  });

  test("tokens verify against the published JWKS and repeat its kid", async () => {
    const jwks = (await (await fetch(host.jwksUrl)).json()) as { keys: Record<string, string>[] };
    const tokens: string[] = [];
    const capture = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch(req) {
        tokens.push(req.headers.get("authorization")!.slice("Bearer ".length));

        return new Response("nope", { status: 401 });
      },
    });
    const audience = `http://127.0.0.1:${capture.port}/mcp`;
    try {
      await host.connect(audience).catch(() => undefined);
    } finally {
      await capture.stop(true);
      await host.connect(fixture.mcpUrl);
    }

    const [token] = tokens;

    expect(decodeProtectedHeader(token!)).toEqual({
      alg: "EdDSA",
      kid: jwks.keys[0]!.kid!,
      typ: "JWT",
    });

    const { payload } = await jwtVerify(token!, createLocalJWKSet(jwks as never), {
      issuer: ISSUER,
      audience,
      algorithms: ["EdDSA"],
    });

    expect(payload.aud).toBe(audience);
  });

  test("an unchecked scope is refused with a visible 403 on the next call", async () => {
    const write = await api("tools/call", { name: "set_counter", arguments: { value: 1 } }, [
      "read",
    ]);

    expect(write.status).toBe(502);
    expect(write.body.error).toMatchObject({ status: 403 });
    expect(write.body.error.message).toContain("insufficient_scope");

    const read = await api("tools/list", {}, ["write"]);

    expect(read.body.error).toMatchObject({ status: 403 });

    const allowed = await api("tools/call", { name: "set_counter", arguments: { value: 7 } }, [
      "read",
      "write",
    ]);

    expect(allowed.body.result.structuredContent.count).toBe(7);
  });

  test("rejects foreign origins, cross-site fetches, other Host headers and unknown scopes", async () => {
    const endpoint = new URL("api/mcp", host.url);
    const post = (headers: Record<string, string>, scopes = ["read"]) =>
      fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...headers },
        body: JSON.stringify({ method: "tools/list", params: {}, scopes }),
      });

    expect((await post({ Origin: "http://127.0.0.1:1" })).status).toBe(403);
    expect((await post({ "Sec-Fetch-Site": "cross-site" })).status).toBe(403);
    expect((await post({ Host: "localhost" })).status).toBe(403);
    expect((await post({}, ["admin"])).status).toBe(400);
    expect((await post({ "Content-Type": "text/plain" })).status).toBe(415);
    expect((await api("ping", {}, ["read"])).status).toBe(400);
  });

  test("refuses non-loopback connector URLs before sending any token", async () => {
    await expect(host.connect("https://example.com/mcp")).rejects.toThrow(/loopback/);
    await expect(host.connect("http://user:pw@127.0.0.1:1/mcp")).rejects.toThrow(/loopback/);

    await host.connect(fixture.mcpUrl);
  });

  test("reload notifies open pages without calling a tool", async () => {
    const before = (await api("tools/call", { name: "stats", arguments: {} }, ["read"])).body.result
      .structuredContent.calls;
    const response = await fetch(new URL("api/events", host.url));
    const reader = response.body!.pipeThrough(new TextDecoderStream()).getReader();
    await reader.read();

    host.reload();
    let text = "";
    while (!text.includes('"type":"reload"')) text += (await reader.read()).value;
    await reader.cancel();

    const after = (await api("tools/call", { name: "stats", arguments: {} }, ["read"])).body.result
      .structuredContent.calls;

    expect(after.show_counter ?? 0).toBe(before.show_counter ?? 0);
  });

  test("validates options", async () => {
    await expect(startDevHost({ issuer: "", subject: "s", scopes: [] })).rejects.toThrow(/issuer/);
    await expect(startDevHost({ issuer: "i", subject: "s", scopes: ["a b"] })).rejects.toThrow(
      /scope/,
    );
    await expect(
      startDevHost({
        issuer: "i",
        subject: "s",
        scopes: [],
        scenarios: [
          { id: "x", tool: "t" },
          { id: "x", tool: "t" },
        ],
      }),
    ).rejects.toThrow(/duplicated/);
    await expect(
      startDevHost({ issuer: "i", subject: "s", scopes: [], requestTimeoutMs: 0 }),
    ).rejects.toThrow(/requestTimeoutMs/);
  });

  test("waits past the old 30-second limit for a long tool call and sends it once", async () => {
    const slowCalls = async (target: DevHost = host) =>
      (await api("tools/call", { name: "stats", arguments: {} }, ["read"], target)).body.result
        .structuredContent.calls.slow ?? 0;
    const before = await slowCalls();

    const { status, body } = await api("tools/call", { name: "slow", arguments: { ms: 31_000 } }, [
      "read",
    ]);

    expect(status).toBe(200);
    expect(body.result.structuredContent).toEqual({ ms: 31_000 });
    expect(await slowCalls()).toBe(before + 1);
  }, 45_000);

  test("reports a call past requestTimeoutMs as a timeout and never retries it", async () => {
    const short = await startDevHost({
      issuer: ISSUER,
      subject: "dev-user",
      scopes: ["read"],
      requestTimeoutMs: 300,
    });
    const connector = await startFixture(short.jwksUrl);
    try {
      await short.connect(connector.mcpUrl);

      const { status, body } = await api(
        "tools/call",
        { name: "slow", arguments: { ms: 1_000 } },
        ["read"],
        short,
      );

      expect(status).toBe(504);
      expect(body.error.message).toMatch(/tools\/call timed out after 0\.3s.*does not retry/);

      await Bun.sleep(1_200);
      const stats = await api("tools/call", { name: "stats", arguments: {} }, ["read"], short);

      expect(stats.body.result.structuredContent.calls.slow).toBe(1);
    } finally {
      await short.close();
      connector.stop();
    }
  });
});

describe("tool form schema flattening", () => {
  const root = {
    $defs: {
      Target: { enum: ["a", "b"], type: "string" },
      A: { $ref: "#/$defs/B" },
      B: { $ref: "#/$defs/A" },
      "with/slash": { type: "integer" },
    },
    definitions: { Legacy: { type: "boolean" } },
  };

  test("follows local refs and keeps sibling keywords", () => {
    expect(flattenProperty(root, { $ref: "#/$defs/Target", description: "where" })).toEqual({
      enum: ["a", "b"],
      type: "string",
      description: "where",
    });
    expect(flattenProperty(root, { $ref: "#/definitions/Legacy" })).toEqual({ type: "boolean" });
    expect(flattenProperty(root, { $ref: "#/$defs/with~1slash" })).toEqual({ type: "integer" });
  });

  test("reads [X, null] unions and nullable types as an optional X", () => {
    expect(
      flattenProperty(root, { anyOf: [{ $ref: "#/$defs/Target" }, { type: "null" }] }),
    ).toMatchObject({
      enum: ["a", "b"],
      nullable: true,
    });
    expect(flattenProperty(root, { oneOf: [{ type: "null" }, { type: "string" }] })).toMatchObject({
      type: "string",
      nullable: true,
    });
    expect(flattenProperty(root, { type: ["integer", "null"] })).toMatchObject({ nullable: true });
  });

  test("gives up on cycles, remote or missing refs and real unions", () => {
    expect(flattenProperty(root, { $ref: "#/$defs/A" })).toBeUndefined();
    expect(flattenProperty(root, { $ref: "https://example.com/schema.json" })).toBeUndefined();
    expect(flattenProperty(root, { $ref: "#/$defs/Missing" })).toBeUndefined();
    expect(
      flattenProperty(root, { anyOf: [{ type: "string" }, { type: "integer" }] }),
    ).toBeUndefined();
  });
});
