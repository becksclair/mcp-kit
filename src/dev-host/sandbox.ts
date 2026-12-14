// The functions below run in the browser, serialized into the sandbox page.
/// <reference lib="dom" />
// Adapted from DevSpace's MIT widget host (see LICENSE.devspace in this directory).
//
// The sandbox proxy page of the MCP Apps double-iframe architecture. The host page frames this
// document from a second loopback origin. It announces `ui/notifications/sandbox-proxy-ready`,
// receives the widget HTML with its declared CSP, renders it in an inner `srcdoc` frame under that
// policy, and relays every JSON-RPC message in both directions.
//
// Two scripts run in the widget document before any of its own markup:
//   - a reporter that forwards CSP violations, uncaught errors, load and content height;
//   - for the `openai` dialect only, a `window.openai` shim whose calls travel to the host page.
// Host-side envelopes (`__devHostSandbox`, `__devHostOpenai`) are never JSON-RPC, so the host
// keeps them apart from the MCP Apps bridge and the log shows which dialect produced each one.

export interface DeclaredCsp {
  connectDomains?: string[];
  resourceDomains?: string[];
  frameDomains?: string[];
  baseUriDomains?: string[];
}

/** The policy the MCP Apps spec describes for a resource's `_meta.ui.csp`. */
export function widgetContentSecurityPolicy(csp: DeclaredCsp | undefined): string {
  const resources = (csp?.resourceDomains ?? []).join(" ");
  const connects = (csp?.connectDomains ?? []).join(" ");
  const frames = (csp?.frameDomains ?? []).join(" ") || "'none'";
  const baseUris = (csp?.baseUriDomains ?? []).join(" ") || "'self'";

  return [
    "default-src 'none'",
    `script-src 'self' 'unsafe-inline' ${resources}`,
    `style-src 'self' 'unsafe-inline' ${resources}`,
    `connect-src 'self' ${connects}`,
    `img-src 'self' data: ${resources}`,
    `font-src 'self' ${resources}`,
    `media-src 'self' data: ${resources}`,
    `frame-src ${frames}`,
    "object-src 'none'",
    `base-uri ${baseUris}`,
  ]
    .map((directive) => directive.trim())
    .join("; ");
}

const INNER_SANDBOX = "allow-scripts allow-same-origin allow-forms";

// Runs first in the widget document, so it observes every violation and error.
function reporter(): void {
  const send = (data: Record<string, unknown>) =>
    window.parent.postMessage({ __devHostSandbox: data }, "*");

  document.addEventListener("securitypolicyviolation", (event) =>
    send({
      kind: "csp-violation",
      directive: event.effectiveDirective,
      blockedURI: event.blockedURI,
      sourceFile: event.sourceFile,
      line: event.lineNumber,
      sample: event.sample,
    }),
  );
  window.addEventListener("error", (event) =>
    send({
      kind: "error",
      message: String(event.message),
      source: event.filename,
      line: event.lineno,
    }),
  );
  window.addEventListener("unhandledrejection", (event) => {
    const reason = event.reason as { message?: unknown } | undefined;

    send({ kind: "unhandledrejection", message: String(reason?.message ?? event.reason) });
  });
  window.addEventListener("load", () => {
    send({ kind: "loaded" });
    let last = -1;
    new ResizeObserver(() => {
      const height = Math.ceil(document.documentElement.scrollHeight);
      if (height === last) return;

      last = height;
      send({ kind: "height", height });
    }).observe(document.documentElement);
  });
}

// Defines `window.openai` before the widget's own scripts run. Calls post to the proxy, which
// relays them to the host page; replies and `set_globals` arrive through `__devHostOpenai`.
function openaiShim(initialGlobals: Record<string, unknown>): void {
  type Pending = { resolve: (value: unknown) => void; reject: (error: Error) => void };
  const pending = new Map<number, Pending>();
  let sequence = 0;

  const call = (op: string, args: unknown) =>
    new Promise((resolve, reject) => {
      const id = ++sequence;
      pending.set(id, { resolve, reject });
      window.parent.postMessage({ __devHostOpenai: { id, op, args } }, "*");
    });

  const openai: Record<string, unknown> = {
    ...initialGlobals,
    callTool: (name: string, args?: Record<string, unknown>) =>
      call("callTool", { name, arguments: args ?? {} }),
    sendFollowUpMessage: (args: unknown) => call("sendFollowUpMessage", args),
    openExternal: (args: unknown) => call("openExternal", args),
    requestDisplayMode: (args: unknown) => call("requestDisplayMode", args),
    requestClose: () => call("requestClose", {}),
    notifyIntrinsicHeight: (height: number) => call("notifyIntrinsicHeight", { height }),
    setWidgetState: (state: unknown) => {
      openai.widgetState = state;

      return call("setWidgetState", { state });
    },
  };

  Object.defineProperty(window, "openai", { value: openai, configurable: false, writable: false });
  Object.defineProperty(window, "__devHostOpenai", {
    value: (message: {
      id?: number;
      op?: string;
      globals?: Record<string, unknown>;
      result?: unknown;
      error?: string;
    }) => {
      if (message.op === "set_globals" && message.globals) {
        Object.assign(openai, message.globals);
        window.dispatchEvent(
          new CustomEvent("openai:set_globals", { detail: { globals: message.globals } }),
        );

        return;
      }

      const waiting = message.id === undefined ? undefined : pending.get(message.id);
      if (!waiting) return;

      pending.delete(message.id!);
      if (message.error === undefined) waiting.resolve(message.result);
      else waiting.reject(new Error(message.error));
    },
  });
}

function sandboxProxyMain(
  config: {
    hostOrigin: string;
    innerSandbox: string;
    reporter: string;
    openaiShim: string;
  },
  buildCsp: typeof widgetContentSecurityPolicy,
): void {
  let inner: HTMLIFrameElement | null = null;
  let openaiGlobals: Record<string, unknown> | undefined;

  const toHost = (message: unknown) => window.parent.postMessage(message, config.hostOrigin);
  const escapeAttribute = (value: string) =>
    value.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/</g, "&lt;");
  const inlineScript = (source: string) =>
    `<script>${source.replace(/<\/script/gi, "<\\/script")}</script>`;

  function render(params: {
    html?: unknown;
    csp?: DeclaredCsp;
    permissions?: Record<string, unknown>;
  }) {
    const policy = buildCsp(params.csp);
    const shim = openaiGlobals
      ? inlineScript(`(${config.openaiShim})(${JSON.stringify(openaiGlobals)});`)
      : "";
    const head =
      inlineScript(`(${config.reporter})();`) +
      shim +
      `<meta http-equiv="Content-Security-Policy" content="${escapeAttribute(policy)}">`;
    let html = String(params.html ?? "");
    const headTag = /<head[^>]*>/i.exec(html);
    html = headTag ? html.replace(headTag[0], headTag[0] + head) : head + html;

    inner?.remove();
    inner = document.createElement("iframe");
    inner.setAttribute("sandbox", config.innerSandbox);
    inner.setAttribute("title", "Widget");
    const allow = Object.entries(params.permissions ?? {})
      .filter(([, value]) => value)
      .map(
        ([name]) =>
          ({
            clipboardWrite: "clipboard-write",
            geolocation: "geolocation",
            camera: "camera",
            microphone: "microphone",
          })[name],
      )
      .filter(Boolean);
    if (allow.length) inner.setAttribute("allow", allow.join("; "));
    inner.srcdoc = html;
    document.body.appendChild(inner);
    toHost({ __devHostSandbox: { kind: "csp-applied", policy, openai: Boolean(openaiGlobals) } });
  }

  // A frame whose color-scheme differs from its embedder's gets an opaque backdrop.
  function followTheme(message: {
    result?: { hostContext?: { theme?: string } };
    method?: string;
    params?: { theme?: string };
  }) {
    const theme =
      message.result?.hostContext?.theme ??
      (message.method === "ui/notifications/host-context-changed"
        ? message.params?.theme
        : undefined);
    if (theme === "light" || theme === "dark") document.documentElement.style.colorScheme = theme;
  }

  window.addEventListener("message", (event) => {
    const message = event.data as Record<string, unknown> | null;
    if (!message || typeof message !== "object") return;

    if (event.source === window.parent) {
      if (event.origin !== config.hostOrigin) return;

      const envelope = message.__devHostOpenai as
        | { op?: string; globals?: Record<string, unknown> }
        | undefined;
      if (envelope) {
        if (envelope.op === "init") {
          openaiGlobals = envelope.globals ?? {};

          return;
        }

        const receive = (
          inner?.contentWindow as { __devHostOpenai?: (value: unknown) => void } | null | undefined
        )?.__devHostOpenai;
        receive?.(envelope);

        return;
      }

      followTheme(message);
      const method = typeof message.method === "string" ? message.method : "";
      if (method.startsWith("ui/notifications/sandbox-")) {
        if (method === "ui/notifications/sandbox-resource-ready")
          render((message.params ?? {}) as never);

        return;
      }

      inner?.contentWindow?.postMessage(message, "*");

      return;
    }

    if (inner && event.source === inner.contentWindow) toHost(message);
  });

  toHost({ jsonrpc: "2.0", method: "ui/notifications/sandbox-proxy-ready", params: {} });
}

export function sandboxProxyHtml(hostOrigin: string): string {
  const config = {
    hostOrigin,
    innerSandbox: INNER_SANDBOX,
    reporter: reporter.toString(),
    openaiShim: openaiShim.toString(),
  };
  const script = `(${sandboxProxyMain.toString()})(${JSON.stringify(config)}, ${widgetContentSecurityPolicy.toString()});`;

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Dev host sandbox</title>
<style>html,body{margin:0;padding:0;height:100%;background:transparent;overflow:hidden}iframe{border:0;width:100%;height:100%;display:block;background:transparent}</style>
</head>
<body>
<script>${script.replace(/<\/script/gi, "<\\/script")}</script>
</body>
</html>`;
}
