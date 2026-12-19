// Adapted from DevSpace's MIT widget host (see the bundled LICENSE.devspace).
//
// A minimal Streamable HTTP MCP client for the host backend. It accepts JSON and SSE replies,
// keeps the server's session ID and negotiated protocol version, and signs every request with a
// fresh token. Requests are never retried: a failed tool call surfaces to the page as it happened.

type Json = Record<string, unknown>;

interface Reply {
  id?: number | string;
  result?: Json;
  error?: { code: number; message: string; data?: unknown };
}

const CLIENT_PROTOCOL_VERSION = "2025-11-25";
/** Long enough for tools that wait on delivery, such as a send that blocks for 45 seconds. */
export const DEFAULT_REQUEST_TIMEOUT_MS = 120_000;

/** A failed MCP request with the HTTP status or JSON-RPC error the server returned. */
export class McpRequestError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly code?: number,
    readonly data?: unknown,
  ) {
    super(message);
  }
}

/** A request the host stopped waiting for. The connector may still complete it. */
export class McpTimeoutError extends McpRequestError {}

async function readReply(response: Response, id: number): Promise<Reply> {
  if (!response.headers.get("content-type")?.includes("text/event-stream")) {
    const json = (await response.json()) as Reply | Reply[];
    const match = [json].flat().find((message) => message.id === id);
    if (!match) throw new McpRequestError(`missing response to request ${id}`);

    return match;
  }

  if (!response.body) throw new McpRequestError("missing MCP event stream");

  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) throw new McpRequestError(`event stream ended before response to request ${id}`);

      const events = (buffer + value).replaceAll("\r\n", "\n").split("\n\n");
      buffer = events.pop() ?? "";
      for (const event of events) {
        const data = event
          .split("\n")
          .filter((line) => line.startsWith("data:"))
          .map((line) => line.slice(5).trimStart())
          .join("\n");
        if (!data) continue;

        const message = JSON.parse(data) as Reply;
        if (message.id === id && (message.result || message.error)) return message;
      }
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

async function httpError(method: string, response: Response): Promise<McpRequestError> {
  const challenge = response.headers.get("www-authenticate") ?? "";
  const error = /error="([^"]*)"/.exec(challenge)?.[1];
  const description = /error_description="([^"]*)"/.exec(challenge)?.[1];
  const body = (await response.text().catch(() => "")).slice(0, 300).trim();
  const detail = [error, description].filter(Boolean).join(": ") || body;

  return new McpRequestError(
    `${method} refused with HTTP ${response.status}${detail ? ` (${detail})` : ""}`,
    response.status,
  );
}

/** One MCP session, bound to one endpoint and one scope selection. */
export class McpSession {
  private nextId = 0;
  private sessionId: string | undefined;
  private protocolVersion: string | undefined;
  private initialized: Promise<void> | undefined;
  private readonly abort = new AbortController();

  constructor(
    private readonly endpoint: URL,
    private readonly sign: () => string | Promise<string>,
    private readonly timeoutMs = DEFAULT_REQUEST_TIMEOUT_MS,
    private readonly clientName = "mcp-kit-smoke",
  ) {}

  private headers(token: string): Record<string, string> {
    return {
      Authorization: `Bearer ${token}`,
      ...(this.sessionId && { "Mcp-Session-Id": this.sessionId }),
      ...(this.protocolVersion && { "MCP-Protocol-Version": this.protocolVersion }),
    };
  }

  private async send(method: string, params?: Json): Promise<Json> {
    const timeout = AbortSignal.timeout(this.timeoutMs);
    try {
      return await this.exchange(method, params, AbortSignal.any([this.abort.signal, timeout]));
    } catch (error) {
      if (!timeout.aborted || this.abort.signal.aborted) throw error;

      throw new McpTimeoutError(
        `${method} timed out after ${this.timeoutMs / 1000}s. The connector may still complete it; the host does not retry.`,
      );
    }
  }

  private async exchange(method: string, params: Json | undefined, signal: AbortSignal) {
    const id = params ? ++this.nextId : undefined;
    const token = await this.sign();
    const response = await fetch(this.endpoint, {
      method: "POST",
      redirect: "error",
      signal,
      headers: {
        ...this.headers(token),
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });

    if (!response.ok) {
      // An expired session answers 404; the next request starts a new one.
      if (response.status === 404 && this.sessionId) this.initialized = undefined;
      throw await httpError(method, response);
    }

    if (id === undefined) {
      await response.body?.cancel();

      return {};
    }

    const reply = await readReply(response, id);
    if (reply.error) {
      const { code, message, data } = reply.error;
      throw new McpRequestError(`${method} failed (${code}): ${message}`, undefined, code, data);
    }

    if (!reply.result) throw new McpRequestError(`${method} returned no result`);

    if (method === "initialize")
      this.sessionId = response.headers.get("mcp-session-id") ?? undefined;

    return reply.result;
  }

  private async initialize(): Promise<void> {
    this.sessionId = undefined;
    this.protocolVersion = undefined;
    const result = await this.send("initialize", {
      protocolVersion: CLIENT_PROTOCOL_VERSION,
      capabilities: {
        extensions: { "io.modelcontextprotocol/ui": { mimeTypes: ["text/html;profile=mcp-app"] } },
      },
      clientInfo: { name: this.clientName, version: "1.0.0" },
    });
    if (typeof result.protocolVersion !== "string")
      throw new McpRequestError("initialize returned no protocol version");

    this.protocolVersion = result.protocolVersion;
    await this.send("notifications/initialized");
  }

  async request(method: string, params: Json = {}): Promise<Json> {
    this.initialized ??= this.initialize().catch((error: unknown) => {
      this.initialized = undefined;
      throw error;
    });
    await this.initialized;

    return this.send(method, params);
  }

  async close(): Promise<void> {
    this.abort.abort();
    if (!this.sessionId) return;

    try {
      const response = await fetch(this.endpoint, {
        method: "DELETE",
        headers: this.headers(await this.sign()),
        redirect: "error",
        signal: AbortSignal.timeout(1500),
      });
      await response.body?.cancel();
    } catch {
      // The connector may already have exited.
    }
  }
}
