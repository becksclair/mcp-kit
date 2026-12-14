// Synthetic loopback connector for dev host tests. It mirrors the integration contract: it binds
// 127.0.0.1:0, verifies host-signed JWTs against MCP_DEV_JWKS_URL, and prints its MCP URL on stdout.
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { fromJsonSchema, McpServer, requireScopes } from "@modelcontextprotocol/server";
import { z } from "zod";
import { createMcpHttpApp } from "../../../src/http.ts";

const WIDGET_URI = "ui://counter/widget.html";
const jwksUri = process.env.MCP_DEV_JWKS_URL;
const issuer = process.env.DEV_ISSUER ?? "https://issuer.example.test";
const widgetPath =
  process.env.DEV_WIDGET_HTML ?? new URL("./widget.html", import.meta.url).pathname;
if (!jwksUri) throw new Error("MCP_DEV_JWKS_URL is required");

const http = createServer();
await new Promise<void>((resolve) => http.listen(0, "127.0.0.1", resolve));
const base = `http://127.0.0.1:${(http.address() as AddressInfo).port}`;

let count = 0;
const calls: Record<string, number> = {};
// Shaped like schemars 2020-12 output: local $refs and nullable unions.
const TARGETS = { enum: ["desk", "kitchen", "hallway"], type: "string" };
const PICK_SCENE = {
  $defs: { Scene: { enum: ["clock", "planet"], type: "string" }, Target: TARGETS },
  properties: { scene: { $ref: "#/$defs/Scene" }, target: { $ref: "#/$defs/Target" } },
  required: ["target", "scene"],
  additionalProperties: false,
  type: "object",
};
const CURRENT_STATUS = {
  $defs: { Target: TARGETS },
  properties: { target: { anyOf: [{ $ref: "#/$defs/Target" }, { type: "null" }] } },
  additionalProperties: false,
  type: "object",
};
const RECURSIVE = {
  $defs: { Node: { type: "object", properties: { child: { $ref: "#/$defs/Node" } } } },
  properties: {
    node: { $ref: "#/$defs/Node" },
  },
  type: "object",
};

const widgetMeta = {
  ui: { resourceUri: WIDGET_URI },
  "openai/outputTemplate": WIDGET_URI,
  "openai/widgetAccessible": true,
};

const runtime = createMcpHttpApp({
  serviceName: "Dev host fixture",
  version: "0.0.0",
  publicBaseUrl: base,
  enableJsonResponse: false,
  auth: {
    mode: "external-jwt",
    issuer,
    jwksUri,
    requiredScopes: ["read"],
    scopesSupported: ["read", "write"],
  },
  createServer: (auth) => {
    const server = new McpServer({ name: "dev-host-fixture", version: "0.0.0" });
    const record = (name: string) => (calls[name] = (calls[name] ?? 0) + 1);

    server.registerTool(
      "whoami",
      { description: "Returns the verified token claims.", inputSchema: z.object({}) },
      async () => {
        const claims =
          (auth?.extra as { claims?: Record<string, unknown> } | undefined)?.claims ?? {};

        return {
          content: [{ type: "text", text: JSON.stringify(claims) }],
          structuredContent: { claims, scopes: auth?.scopes ?? [] },
        };
      },
    );
    server.registerTool(
      "show_counter",
      {
        title: "Show counter",
        description: "Adds step to the counter and renders the widget.",
        inputSchema: z.object({
          step: z.number().int().min(1).max(10).optional().describe("Amount to add"),
          label: z.enum(["plain", "fancy"]).optional(),
          loud: z.boolean().optional(),
        }),
        _meta: widgetMeta,
      },
      async ({ step = 1, label = "plain", loud = false }) => {
        record("show_counter");
        count += step;

        return {
          content: [{ type: "text", text: `count ${count}` }],
          structuredContent: { count, label, loud },
          _meta: { "fixture/call": calls.show_counter },
        };
      },
    );
    server.registerTool(
      "set_counter",
      {
        description: "Sets the counter. Needs the write scope.",
        inputSchema: z.object({ value: z.number().int() }),
        scopeChallenge: requireScopes("read", "write"),
        _meta: widgetMeta,
      },
      async ({ value }) => {
        record("set_counter");
        count = value;

        return {
          content: [{ type: "text", text: `count ${count}` }],
          structuredContent: { count, label: "plain", loud: false },
        };
      },
    );
    const echo = async (args: unknown) => ({
      content: [{ type: "text" as const, text: JSON.stringify(args) }],
      structuredContent: { received: args as Record<string, unknown> },
    });
    server.registerTool(
      "pick_scene",
      { description: "Echoes its arguments.", inputSchema: fromJsonSchema(PICK_SCENE as never) },
      echo,
    );
    server.registerTool(
      "current_status",
      {
        description: "Echoes its arguments.",
        inputSchema: fromJsonSchema(CURRENT_STATUS as never),
      },
      echo,
    );
    server.registerTool(
      "recursive",
      { description: "Echoes its arguments.", inputSchema: fromJsonSchema(RECURSIVE as never) },
      echo,
    );
    // Widget-callable tools whose results must never become the replayed result.
    server.registerTool(
      "fail_counter",
      { description: "Always fails.", inputSchema: z.object({}), _meta: widgetMeta },
      async () => ({
        content: [{ type: "text", text: "failed" }],
        structuredContent: { count: 999, label: "plain", loud: false },
        isError: true,
      }),
    );
    server.registerTool(
      "plain_note",
      {
        description: "Widget-callable, renders no widget.",
        inputSchema: z.object({}),
        _meta: { "openai/widgetAccessible": true },
      },
      async () => ({
        content: [{ type: "text", text: "note" }],
        structuredContent: { count: 777, label: "plain", loud: false },
      }),
    );
    // A long-running tool, like a send that waits for delivery: it counts each call it receives.
    server.registerTool(
      "slow",
      {
        description: "Waits ms milliseconds, then answers.",
        inputSchema: z.object({ ms: z.number().int().min(0) }),
      },
      async ({ ms }) => {
        record("slow");
        await new Promise((resolve) => setTimeout(resolve, ms));

        return { content: [{ type: "text", text: `waited ${ms}` }], structuredContent: { ms } };
      },
    );
    server.registerTool(
      "stats",
      { description: "Side-effect-free call counts.", inputSchema: z.object({}) },
      async () => ({
        content: [{ type: "text", text: JSON.stringify(calls) }],
        structuredContent: { calls, count },
      }),
    );
    server.registerResource(
      "counter-widget",
      WIDGET_URI,
      { mimeType: "text/html;profile=mcp-app" },
      async () => ({
        contents: [
          {
            uri: WIDGET_URI,
            mimeType: "text/html;profile=mcp-app",
            text: readFileSync(widgetPath, "utf8"),
            _meta: { ui: { csp: { connectDomains: [], resourceDomains: [] } } },
          },
        ],
      }),
    );

    return server;
  },
});
http.on("request", runtime.app);

process.stdout.write(`${base}/mcp\n`);
const stop = () => http.close(() => process.exit(0));
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
