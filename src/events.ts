import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Request, Response } from "express";

export const MCP_EVENTS_PROTOCOL_VERSION = "2026-07-28";

export interface McpEventDescriptor {
  name: string;
  description: string;
  delivery: Array<"webhook">;
  inputSchema: Record<string, unknown>;
  payloadSchema: Record<string, unknown>;
}

export interface McpEventSubscribeParams {
  name: string;
  arguments: Record<string, unknown>;
  delivery: {
    mode: "webhook";
    url: string;
    secret: string;
  };
  ttlMs?: number;
}

export interface McpEventUnsubscribeParams {
  name: string;
  arguments: Record<string, unknown>;
  delivery: {
    url: string;
  };
}

export interface McpEventSubscribeResult {
  id: string;
  refreshBefore: string;
  cursor?: string | null;
  truncated?: boolean;
}

export interface McpEventsHandlerOptions {
  serverInfo: { name: string; version: string };
  instructions?: string;
  supportedVersions?: string[];
  discoverTtlMs?: number;
  listEvents: (req: Request) => McpEventDescriptor[] | Promise<McpEventDescriptor[]>;
  subscribe: (
    req: Request,
    params: McpEventSubscribeParams,
  ) => McpEventSubscribeResult | Promise<McpEventSubscribeResult>;
  unsubscribe: (req: Request, params: McpEventUnsubscribeParams) => void | Promise<void>;
}

export class McpEventsRpcError extends Error {
  constructor(
    readonly code: number,
    message: string,
  ) {
    super(message);
    this.name = "McpEventsRpcError";
  }
}

export function signWebhookPayload(secret: string, body: string): string {
  return `sha256=${createHmac("sha256", secret).update(body).digest("hex")}`;
}

export function verifyWebhookSignature(secret: string, body: string, signature: string): boolean {
  const expected = signWebhookPayload(secret, body);
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signature, "utf8");
  if (a.length !== b.length) return false;

  return timingSafeEqual(a, b);
}

/**
 * Sends a signed webhook verification challenge (`mcp.events.verify`) and requires the subscriber
 * to echo the challenge back with HTTP 2xx before activating the subscription.
 */
export async function sendVerificationEcho(
  url: string,
  subscriptionId: string,
  secret: string,
  options: { fetchImpl?: typeof fetch; timeoutMs?: number } = {},
): Promise<void> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const challenge = randomBytes(24).toString("base64url");
  const body = JSON.stringify({
    type: "verification",
    subscriptionId,
    challenge,
  });
  const signature = signWebhookPayload(secret, body);

  const response = await fetchImpl(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-MCP-Signature-256": signature,
    },
    body,
    signal: AbortSignal.timeout(options.timeoutMs ?? 5_000),
  });
  if (!response.ok) {
    throw new Error(`Webhook verification failed with HTTP ${response.status}`);
  }

  const parsed = (await response.json().catch(() => null)) as Record<string, unknown> | null;
  if (!parsed || parsed.challenge !== challenge) {
    throw new Error("Webhook verification did not echo challenge");
  }
}

/**
 * Returns an `interceptRpc` callback compatible with `createMcpHttpApp` that handles the
 * `2026-07-28` MCP Events JSON-RPC methods (`server/discover`, `events/list`, `events/subscribe`,
 * `events/unsubscribe`) and lets all other methods fall through to the MCP SDK transport.
 */
export function createMcpEventsHandler(
  options: McpEventsHandlerOptions,
): (req: Request, res: Response) => Promise<boolean> {
  const supportedVersions = options.supportedVersions ?? [
    MCP_EVENTS_PROTOCOL_VERSION,
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
  ];

  const discoverResult = {
    resultType: "complete",
    supportedVersions,
    ttlMs: options.discoverTtlMs ?? 3_600_000,
    cacheScope: "client",
    capabilities: { tools: {}, events: {} },
    ...(options.instructions ? { instructions: options.instructions } : {}),
    _meta: { "io.modelcontextprotocol/serverInfo": options.serverInfo },
  };

  return async (req: Request, res: Response): Promise<boolean> => {
    const rpc = (req.body ?? {}) as Record<string, unknown>;
    const method = typeof rpc.method === "string" ? rpc.method : "";
    const version = req.header("mcp-protocol-version")?.trim();
    const isEventsMethod =
      method === "server/discover" ||
      (version === MCP_EVENTS_PROTOCOL_VERSION &&
        (method === "events/list" ||
          method === "events/subscribe" ||
          method === "events/unsubscribe"));
    if (!isEventsMethod) return false;

    const id = (rpc.id as string | number | null | undefined) ?? null;
    const params = (rpc.params ?? {}) as Record<string, unknown>;

    try {
      if (method === "server/discover") {
        res.json({ jsonrpc: "2.0", id, result: discoverResult });
        return true;
      }

      if (method === "events/list") {
        const events = await options.listEvents(req);
        res.json({ jsonrpc: "2.0", id, result: { events } });
        return true;
      }

      const name = typeof params.name === "string" ? params.name : "";
      const headerName = req.headers["mcp-name"];
      if (headerName !== undefined && headerName !== name) {
        throw new McpEventsRpcError(-32043, "Mcp-Name header does not match event name.");
      }

      const delivery = (params.delivery ?? {}) as Record<string, unknown>;
      const url = typeof delivery.url === "string" ? delivery.url : "";
      if (!name || !url || !URL.canParse(url)) {
        throw new McpEventsRpcError(-32602, "Event name and valid delivery.url are required.");
      }

      const args =
        params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
          ? (params.arguments as Record<string, unknown>)
          : {};

      if (method === "events/subscribe") {
        const secret = typeof delivery.secret === "string" ? delivery.secret : "";
        if (delivery.mode !== "webhook" || !secret) {
          throw new McpEventsRpcError(-32602, 'delivery requires mode "webhook", url, and secret.');
        }

        const result = await options.subscribe(req, {
          name,
          arguments: args,
          delivery: { mode: "webhook", url, secret },
          ...(typeof params.ttlMs === "number" ? { ttlMs: params.ttlMs } : {}),
        });
        res.json({
          jsonrpc: "2.0",
          id,
          result: {
            resultType: "complete",
            id: result.id,
            refreshBefore: result.refreshBefore,
            cursor: result.cursor ?? null,
            truncated: result.truncated ?? false,
          },
        });
        return true;
      }

      await options.unsubscribe(req, { name, arguments: args, delivery: { url } });
      res.json({ jsonrpc: "2.0", id, result: {} });
      return true;
    } catch (error) {
      const rpcError =
        error instanceof McpEventsRpcError
          ? error
          : new McpEventsRpcError(-32602, error instanceof Error ? error.message : String(error));
      res.json({ jsonrpc: "2.0", id, error: { code: rpcError.code, message: rpcError.message } });
      return true;
    }
  };
}
