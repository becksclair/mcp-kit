import { createHmac, randomBytes, randomUUID } from "node:crypto";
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
    /** JSON-RPC `error.data`, such as `{ reason: "challenge_failed" }`. */
    readonly data?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "McpEventsRpcError";
  }
}

const WEBHOOK_SECRET_PREFIX = "whsec_";

function decodeWebhookSecret(secret: string): Buffer {
  const encoded = secret.startsWith(WEBHOOK_SECRET_PREFIX)
    ? secret.slice(WEBHOOK_SECRET_PREFIX.length)
    : "";
  const key = Buffer.from(encoded, "base64");
  if (key.toString("base64") !== encoded || key.length < 24 || key.length > 64) {
    throw new McpEventsRpcError(
      -32602,
      "delivery.secret must be whsec_ followed by 24 to 64 bytes of padded standard base64.",
      { reason: "invalid_secret" },
    );
  }

  return key;
}

export interface SignWebhookInput {
  /** The body's `eventId`. Keep it and the body unchanged across retries. */
  webhookId: string;
  /** The `id` returned by `events/subscribe`. */
  subscriptionId: string;
  /** The subscriber's `whsec_` secret. */
  secret: string;
  /** The exact serialized body to POST. */
  body: string;
  /** Signing time in Unix seconds. Defaults to now. Receivers reject old timestamps, so sign each attempt. */
  timestampSec?: number;
}

/** Returns the Standard Webhooks headers MCP Events hosts verify, plus `X-MCP-Subscription-Id`. */
export function signWebhook(input: SignWebhookInput): Record<string, string> {
  const key = decodeWebhookSecret(input.secret);
  const timestamp = String(Math.floor(input.timestampSec ?? Date.now() / 1000));
  const signature = createHmac("sha256", key)
    .update(`${input.webhookId}.${timestamp}.${input.body}`)
    .digest("base64");

  return {
    "Content-Type": "application/json",
    "Webhook-Id": input.webhookId,
    "Webhook-Timestamp": timestamp,
    "Webhook-Signature": `v1,${signature}`,
    "X-MCP-Subscription-Id": input.subscriptionId,
  };
}

function callbackError(message: string, reason: string): McpEventsRpcError {
  return new McpEventsRpcError(-32015, `Callback verification failed: ${message}.`, { reason });
}

/**
 * Sends a signed verification challenge and requires the subscriber to echo it with HTTP 2xx.
 * Call it before activating a subscription. A failure is a `CallbackEndpointError` the events
 * handler returns to the client as is.
 */
export async function sendVerificationEcho(
  url: string,
  subscriptionId: string,
  secret: string,
  options: { fetchImpl?: typeof fetch; timeoutMs?: number } = {},
): Promise<void> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const challenge = randomBytes(24).toString("base64url");
  const body = JSON.stringify({ type: "verification", challenge });
  const headers = signWebhook({
    webhookId: `msg_verification_${randomUUID()}`,
    subscriptionId,
    secret,
    body,
  });

  let status: number;
  let text: string;
  try {
    const response = await fetchImpl(url, {
      method: "POST",
      headers,
      body,
      redirect: "manual",
      signal: AbortSignal.timeout(options.timeoutMs ?? 5_000),
    });
    status = response.status;
    text = await response.text();
  } catch (error) {
    if (error instanceof Error && error.name === "TimeoutError") {
      throw callbackError("the callback timed out", "timeout");
    }

    throw callbackError("the callback could not be reached", "connection_refused");
  }

  if (status < 200 || status >= 300) {
    const reason = status >= 500 ? "http_5xx" : status >= 400 ? "http_4xx" : "challenge_failed";
    throw callbackError(`HTTP ${status}`, reason);
  }

  let echoed: unknown;
  try {
    echoed = (JSON.parse(text) as { challenge?: unknown } | null)?.challenge;
  } catch {
    echoed = undefined;
  }
  if (echoed !== challenge) {
    throw callbackError("the challenge was not echoed", "challenge_failed");
  }
}

/**
 * Returns an `interceptRpc` callback for `createMcpHttpApp` that answers `server/discover`,
 * `events/list`, `events/subscribe` and `events/unsubscribe` on every protocol version. Hosts either
 * discover on `2026-07-28` (ChatGPT) or negotiate an earlier version with `initialize` (Overseer).
 * Other methods fall through, marked in `res.locals.mcpEvents` so the app advertises `events` in the
 * `initialize` result and serves tools and resources on `2026-07-28`. Advertising needs
 * `createServer` to return an SDK `McpServer`.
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
    cacheScope: "private",
    capabilities: { tools: {}, events: {} },
    ...(options.instructions ? { instructions: options.instructions } : {}),
    _meta: { "io.modelcontextprotocol/serverInfo": options.serverInfo },
  };

  return async (req: Request, res: Response): Promise<boolean> => {
    const rpc = (req.body ?? {}) as Record<string, unknown>;
    const method = typeof rpc.method === "string" ? rpc.method : "";
    const isEventsMethod =
      method === "server/discover" ||
      method === "events/list" ||
      method === "events/subscribe" ||
      method === "events/unsubscribe";
    if (!isEventsMethod) {
      const version = req.header("mcp-protocol-version")?.trim();
      res.locals.mcpEvents = { stateless: version === MCP_EVENTS_PROTOCOL_VERSION };
      return false;
    }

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

        decodeWebhookSecret(secret);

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
      const { code, message, data } = rpcError;
      res.json({ jsonrpc: "2.0", id, error: { code, message, ...(data && { data }) } });
      return true;
    }
  };
}
