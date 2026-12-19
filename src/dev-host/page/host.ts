// Browser half of the dev host. Adapted from DevSpace's MIT widget host (see LICENSE.devspace).
//
// The page never talks to the connector: every MCP request goes through the host backend's /api,
// which signs a token for the scopes checked here. Widgets render in the sandbox proxy on a second
// origin and speak either MCP Apps (`ui/*`, driven by AppBridge) or the `window.openai` shim.

import { AppBridge } from "@modelcontextprotocol/ext-apps/app-bridge";
import { flattenProperty } from "./schema.ts";
import type { JsonSchema } from "./schema.ts";

type Json = Record<string, unknown>;
type Theme = "light" | "dark";
type Mode = "inline" | "fullscreen" | "pip";
type Dialect = "apps" | "openai";
type Channel = "apps" | "openai" | "mcp" | "sandbox" | "host";
type BridgeTransport = Parameters<AppBridge["connect"]>[0];
type BridgeMessage = Parameters<BridgeTransport["send"]>[0];

interface Tool {
  name: string;
  title?: string;
  description?: string;
  inputSchema?: JsonSchema;
  _meta?: Json;
}

type Scenario =
  | { id: string; label?: string; tool: string; args?: Json }
  | { id: string; label?: string; uri: string; result: Json };

interface HostState {
  connected: boolean;
  mcpUrl?: string;
  issuer: string;
  subject: string;
  scopes: string[];
  scenarios: Scenario[];
  sandboxUrl: string;
}

interface Display {
  tool?: Tool;
  uri: string;
  input: Json;
  result: Json;
  /** Who produced the result; a widget call to the mounted widget's tool replaces the replay. */
  source?: "widget";
  /** For a widget result, the host display it replaced; overlapping widget calls share it. */
  base?: Display;
}

interface Mounted {
  bridge: AppBridge;
  frameHost: HTMLDivElement;
  iframe: HTMLIFrameElement;
  dialect: Dialect;
  uri: string;
  post(message: unknown): void;
}

const WIDGET_MIME_TYPES = new Set(["text/html;profile=mcp-app", "text/html+skybridge"]);
const READY_TIMEOUT_MS = 15_000;
const SETTLE_MS = 300;
const LOG_LIMIT = 500;

// Host style variables from the MCP Apps spec, so widgets that theme from them render here too.
const STYLE_VARIABLES: Record<Theme, Record<string, string>> = {
  light: {
    "--color-background-primary": "#ffffff",
    "--color-background-secondary": "#f5f5f3",
    "--color-text-primary": "#1d1d1b",
    "--color-text-secondary": "#55554f",
    "--color-text-danger": "#b42318",
    "--color-border-primary": "#d6d6d0",
    "--font-sans": 'system-ui, -apple-system, "Segoe UI", sans-serif',
    "--font-mono": "ui-monospace, SFMono-Regular, Menlo, monospace",
    "--border-radius-md": "6px",
    "--border-radius-lg": "8px",
  },
  dark: {
    "--color-background-primary": "#1f1f1d",
    "--color-background-secondary": "#2a2a27",
    "--color-text-primary": "#ececea",
    "--color-text-secondary": "#bdbdb6",
    "--color-text-danger": "#f97066",
    "--color-border-primary": "#3a3a36",
    "--font-sans": 'system-ui, -apple-system, "Segoe UI", sans-serif',
    "--font-mono": "ui-monospace, SFMono-Regular, Menlo, monospace",
    "--border-radius-md": "6px",
    "--border-radius-lg": "8px",
  },
};

function byId<T extends HTMLElement>(id: string): T {
  const element = document.getElementById(id);
  if (!element) throw new Error(`missing #${id}`);

  return element as T;
}

const ui = {
  connection: byId<HTMLSpanElement>("connection"),
  status: byId<HTMLElement>("harness-status"),
  error: byId<HTMLParagraphElement>("harness-error"),
  scenarioList: byId<HTMLUListElement>("scenario-list"),
  scenarioEmpty: byId<HTMLParagraphElement>("scenario-empty"),
  toolFilter: byId<HTMLInputElement>("tool-filter"),
  toolList: byId<HTMLUListElement>("tool-list"),
  scopeList: byId<HTMLDivElement>("scope-list"),
  start: byId<HTMLElement>("getting-started"),
  startText: byId<HTMLParagraphElement>("start-text"),
  startAction: byId<HTMLButtonElement>("start-action"),
  toolPane: byId<HTMLElement>("tool-pane"),
  toolHeading: byId<HTMLHeadingElement>("tool-heading"),
  toolDescription: byId<HTMLParagraphElement>("tool-description"),
  toolForm: byId<HTMLFormElement>("tool-form"),
  toolFields: byId<HTMLDivElement>("tool-fields"),
  toolArgs: byId<HTMLPreElement>("tool-args"),
  toolCall: byId<HTMLButtonElement>("tool-call"),
  toolScopes: byId<HTMLSpanElement>("tool-scopes"),
  toolOutcome: byId<HTMLDivElement>("tool-outcome"),
  widgetPane: byId<HTMLElement>("widget-pane"),
  widgetSource: byId<HTMLParagraphElement>("widget-source"),
  dialect: byId<HTMLSelectElement>("dialect"),
  theme: byId<HTMLSelectElement>("theme"),
  width: byId<HTMLSelectElement>("width"),
  mode: byId<HTMLSelectElement>("mode"),
  reloadWidget: byId<HTMLButtonElement>("reload-widget"),
  replay: byId<HTMLButtonElement>("replay"),
  teardown: byId<HTMLButtonElement>("teardown"),
  stage: byId<HTMLDivElement>("stage"),
  log: byId<HTMLOListElement>("log"),
  logCount: byId<HTMLSpanElement>("log-count"),
  logClear: byId<HTMLButtonElement>("log-clear"),
  cspCount: byId<HTMLSpanElement>("csp-count"),
  cspPolicy: byId<HTMLPreElement>("csp-policy"),
  cspViolations: byId<HTMLUListElement>("csp-violations"),
};

const query = new URLSearchParams(location.search);
const pick = <T extends string>(value: string | null, allowed: readonly T[], fallback: T): T =>
  allowed.includes(value as T) ? (value as T) : fallback;
const view = {
  scenario: query.get("scenario") ?? undefined,
  tool: query.get("tool") ?? undefined,
  theme: pick<Theme>(query.get("theme"), ["light", "dark"], "light"),
  width: Math.min(1600, Math.max(240, Number(query.get("width")) || 480)),
  mode: pick<Mode>(query.get("mode"), ["inline", "fullscreen", "pip"], "inline"),
  dialect: pick<Dialect>(query.get("dialect"), ["apps", "openai"], "apps"),
};

let host: HostState | undefined;
let tools: Tool[] = [];
let checkedScopes = new Set<string>();
let selectedTool: Tool | undefined;
let display: Display | undefined;
let mounted: Mounted | undefined;
let routed = false;
let runId = 0;
let failures = 0;
let lastFailure = "";
let cspViolations = 0;
let logCount = 0;
let widgetState: unknown = null;

class HostError extends Error {}

class RpcError extends Error {
  constructor(
    message: string,
    readonly status?: number,
    readonly scope?: string,
  ) {
    super(message);
  }
}

// ---- page state ----

function setState(next: "loading" | "ready" | "error", message?: string): void {
  // A widget failure outlives later runs until the next mount resets it.
  if (next === "ready" && failures > 0) return setState("error", lastFailure);

  document.documentElement.dataset.harnessState = next;
  ui.status.textContent = next;
  ui.error.hidden = next !== "error";
  ui.error.textContent = next === "error" ? (message ?? "unknown error") : "";
}

function resetFailures(): void {
  failures = 0;
  lastFailure = "";
  cspViolations = 0;
  document.documentElement.dataset.harnessFailures = "0";
  document.documentElement.dataset.harnessCspViolations = "0";
  ui.cspCount.textContent = "0";
  ui.cspViolations.replaceChildren();
}

function recordFailure(message: string): void {
  failures += 1;
  document.documentElement.dataset.harnessFailures = String(failures);
  log("host", "!", `widget failure: ${message}`);
  lastFailure = failures === 1 ? message : `${message} (and ${failures - 1} earlier)`;
  setState("error", lastFailure);
}

function updateUrl(): void {
  const params = new URLSearchParams();
  if (view.scenario) params.set("scenario", view.scenario);
  if (view.tool) params.set("tool", view.tool);
  params.set("theme", view.theme);
  params.set("width", String(view.width));
  params.set("mode", view.mode);
  params.set("dialect", view.dialect);
  history.replaceState(null, "", `${location.pathname}?${params}`);
}

function log(channel: Channel, direction: string, summary: string, payload?: unknown): void {
  logCount += 1;
  ui.logCount.textContent = String(logCount);

  const item = document.createElement("li");
  item.dataset.channel = channel;
  const label = document.createElement("span");
  label.className = `channel channel-${channel}`;
  label.textContent = channel;
  const arrow = document.createElement("span");
  arrow.className = "direction";
  arrow.textContent = ` ${direction} `;
  item.append(label, arrow, document.createTextNode(summary));

  if (payload !== undefined) {
    const details = document.createElement("details");
    const summaryElement = document.createElement("summary");
    summaryElement.textContent = "payload";
    const pre = document.createElement("pre");
    const text = JSON.stringify(payload, null, 2) ?? String(payload);
    pre.textContent =
      text.length > 20_000 ? `${text.slice(0, 20_000)}\n… (${text.length} chars)` : text;
    details.append(summaryElement, pre);
    item.append(details);
  }

  ui.log.append(item);
  while (ui.log.childElementCount > LOG_LIMIT) ui.log.firstElementChild?.remove();
}

function describe(message: unknown): string {
  const record = (message ?? {}) as {
    id?: unknown;
    method?: unknown;
    error?: { message?: unknown };
  };
  if (typeof record.method === "string")
    return record.id === undefined ? record.method : `${record.method} #${String(record.id)}`;
  if (record.error) return `error #${String(record.id)}: ${String(record.error.message)}`;

  return `response #${String(record.id)}`;
}

function delay(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function withTimeout<T>(promise: Promise<T>, message: string): Promise<T> {
  return Promise.race([
    promise,
    delay(READY_TIMEOUT_MS).then(() => {
      throw new HostError(message);
    }),
  ]);
}

// ---- backend ----

async function rpc(method: string, params: Json): Promise<Json> {
  const scopes = host!.scopes.filter((scope) => checkedScopes.has(scope));
  const response = await fetch("/api/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method, params, scopes }),
  });
  const body = (await response.json().catch(() => ({}))) as {
    result?: Json;
    error?: { message?: string; status?: number };
    auth?: { scope?: string };
  };
  const scope = body.auth?.scope ?? scopes.join(" ");
  log(
    "mcp",
    "→",
    `${method}${params.name ? ` ${String(params.name)}` : ""} [scope: ${scope || "none"}]`,
    params,
  );
  if (!response.ok || !body.result) {
    const message = body.error?.message ?? `HTTP ${response.status}`;
    log("mcp", "←", `${method} failed: ${message}`);
    throw new RpcError(message, body.error?.status, scope);
  }

  log("mcp", "←", method, body.result);

  return body.result;
}

async function loadTools(): Promise<void> {
  const all: Tool[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < 20; page += 1) {
    const result = await rpc("tools/list", cursor ? { cursor } : {});
    all.push(...((result.tools as Tool[] | undefined) ?? []));
    cursor = typeof result.nextCursor === "string" ? result.nextCursor : undefined;
    if (!cursor) break;
  }

  tools = all;
  renderToolList();
}

function resourceUri(tool: Tool | undefined): string | undefined {
  const meta = tool?._meta ?? {};
  const value =
    (meta.ui as { resourceUri?: unknown } | undefined)?.resourceUri ??
    meta["ui/resourceUri"] ??
    meta["openai/outputTemplate"];

  return typeof value === "string" ? value : undefined;
}

function appVisible(tool: Tool | undefined, dialect: Dialect): boolean {
  if (!tool) return false;

  const visibility = (tool._meta?.ui as { visibility?: unknown } | undefined)?.visibility;
  const apps = !Array.isArray(visibility) || visibility.includes("app");
  if (dialect === "apps") return apps;

  return tool._meta?.["openai/widgetAccessible"] === true || (Array.isArray(visibility) && apps);
}

async function readResource(
  uri: string,
): Promise<{ html: string; csp?: Json; permissions?: Json }> {
  const result = await rpc("resources/read", { uri });
  const contents = (result.contents as Json[] | undefined) ?? [];
  const content = contents.find((entry) => entry.uri === uri) ?? contents[0];
  if (!content) throw new HostError(`resources/read ${uri} returned no contents`);
  if (!WIDGET_MIME_TYPES.has(String(content.mimeType)))
    throw new HostError(
      `${uri} has MIME type ${String(content.mimeType)}, expected text/html;profile=mcp-app`,
    );
  if (typeof content.text !== "string") throw new HostError(`${uri} has no HTML text`);

  const meta = (content._meta ?? {}) as Json;
  const declared = (meta.ui as { csp?: Json; permissions?: Json } | undefined) ?? {};
  const openaiCsp = meta["openai/widgetCSP"] as
    | { connect_domains?: string[]; resource_domains?: string[] }
    | undefined;
  const csp =
    declared.csp ??
    (openaiCsp && {
      connectDomains: openaiCsp.connect_domains,
      resourceDomains: openaiCsp.resource_domains,
    });

  return { html: content.text, csp, permissions: declared.permissions };
}

// ---- widget ----

function hostContext(tool: Tool | undefined): Json {
  return {
    ...(tool && { toolInfo: { tool } }),
    theme: view.theme,
    styles: { variables: STYLE_VARIABLES[view.theme] },
    displayMode: view.mode,
    availableDisplayModes: ["inline", "fullscreen", "pip"],
    containerDimensions: { width: view.width, maxHeight: 4000 },
    locale: navigator.language,
    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    userAgent: "mcp-kit-dev-host/1.0",
    platform: "web",
    deviceCapabilities: { touch: false, hover: true },
    safeAreaInsets: { top: 0, right: 0, bottom: 0, left: 0 },
  };
}

function openaiGlobals(current: Display): Json {
  return {
    theme: view.theme,
    locale: navigator.language,
    userAgent: { device: { type: "desktop" }, capabilities: { hover: true, touch: false } },
    maxHeight: 4000,
    displayMode: view.mode,
    view: { mode: view.mode },
    safeArea: { insets: { top: 0, right: 0, bottom: 0, left: 0 } },
    toolInput: current.input,
    toolOutput: current.result.structuredContent ?? null,
    toolResponseMetadata: current.result._meta ?? null,
    widgetState,
  };
}

function setFrameHeight(height: unknown): void {
  if (!mounted || typeof height !== "number" || view.mode === "fullscreen") return;

  mounted.iframe.style.height = `${Math.ceil(height)}px`;
}

function applyFrameLayout(): void {
  if (!mounted) return;

  const { frameHost } = mounted;
  frameHost.style.width = `${view.width}px`;
  frameHost.classList.toggle("fullscreen", view.mode === "fullscreen");
  frameHost.classList.toggle("pip", view.mode === "pip");
  frameHost.querySelector(".exit-mode")?.remove();
  if (view.mode !== "inline") {
    const exit = document.createElement("button");
    exit.type = "button";
    exit.className = "exit-mode small";
    exit.textContent = "Exit to inline (Esc)";
    exit.addEventListener("click", () => setMode("inline"));
    frameHost.prepend(exit);
  }
}

function setMode(mode: Mode): void {
  view.mode = mode;
  ui.mode.value = mode;
  updateUrl();
  applyFrameLayout();
  if (!mounted) return;

  log(mounted.dialect, "→", `display mode ${mode}`);
  if (mounted.dialect === "apps") void mounted.bridge.sendHostContextChange({ displayMode: mode });
  else
    mounted.post({
      __devHostOpenai: { op: "set_globals", globals: { displayMode: mode, view: { mode } } },
    });
}

function sendResult(target: Mounted, current: Display): void {
  if (target.dialect === "apps") {
    void target.bridge.sendToolInput({ arguments: current.input });
    void target.bridge.sendToolResult(current.result as never);

    return;
  }

  const { toolInput, toolOutput, toolResponseMetadata } = openaiGlobals(current);
  target.post({
    __devHostOpenai: {
      op: "set_globals",
      globals: { toolInput, toolOutput, toolResponseMetadata },
    },
  });
}

async function unmount(reason: string, notify: boolean): Promise<void> {
  const current = mounted;
  if (!current) return;

  mounted = undefined;
  if (notify && current.dialect === "apps") {
    log("apps", "→", `ui/resource-teardown (${reason})`);
    await withTimeout(current.bridge.teardownResource({}), "teardown timed out").catch(
      (error: unknown) =>
        log("host", "!", `teardown: ${error instanceof Error ? error.message : String(error)}`),
    );
  }

  await current.bridge.close().catch(() => undefined);
  current.frameHost.remove();
}

async function callFromWidget(from: Mounted, name: string, args: Json): Promise<Json> {
  const { dialect } = from;
  const tool = tools.find((candidate) => candidate.name === name);
  if (!tool) throw new Error(`unknown tool ${name}`);
  if (!appVisible(tool, dialect))
    throw new Error(
      dialect === "apps"
        ? `${name} is not visible to apps (_meta.ui.visibility excludes "app")`
        : `${name} is not widget-accessible (set _meta["openai/widgetAccessible"] or ui.visibility)`,
    );

  const replaced = display?.base ?? display;
  const result = await rpc("tools/call", { name, arguments: args });
  // The widget already has this result as its call's response, so it is not delivered again;
  // later remounts and replays use it, unless the mount changed or the host set a new display.
  if (
    mounted === from &&
    (display?.base ?? display) === replaced &&
    !result.isError &&
    resourceUri(tool) === from.uri
  ) {
    display = { tool, uri: from.uri, input: args, result, source: "widget", base: replaced };
    log("host", "·", `replay target: ${describeDisplay(display)}`);
  }

  return result;
}

function describeDisplay(current: Display): string {
  return `${current.tool?.name ?? current.uri} result from the ${current.source ?? "host"}`;
}

async function handleOpenai(message: { id?: number; op?: string; args?: Json }): Promise<void> {
  const current = mounted;
  if (!current || message.id === undefined) return;

  log("openai", "←", `${message.op ?? "?"} #${message.id}`, message.args);
  const args = message.args ?? {};
  let result: unknown = null;
  let error: string | undefined;
  try {
    switch (message.op) {
      case "callTool":
        result = await callFromWidget(current, String(args.name), (args.arguments as Json) ?? {});
        break;
      case "setWidgetState":
        widgetState = args.state ?? null;
        break;
      case "requestDisplayMode":
        setMode(pick<Mode>(String(args.mode), ["inline", "fullscreen", "pip"], view.mode));
        result = { mode: view.mode };
        break;
      case "notifyIntrinsicHeight":
        setFrameHeight(args.height);
        break;
      case "openExternal":
        window.open(String(args.href), "_blank", "noopener,noreferrer");
        break;
      case "sendFollowUpMessage":
        break;
      case "requestClose":
        void teardown("requested by the widget");
        break;
      default:
        throw new Error(`unsupported window.openai call ${String(message.op)}`);
    }
  } catch (caught) {
    error = caught instanceof Error ? caught.message : String(caught);
  }

  if (mounted !== current) return;

  log(
    "openai",
    "→",
    `${error ? "error" : "reply"} #${message.id}${error ? `: ${error}` : ""}`,
    result,
  );
  current.post({ __devHostOpenai: { id: message.id, result, error } });
}

function handleSandbox(data: Json, signals: { loaded: () => void }): void {
  switch (data.kind) {
    case "csp-applied":
      ui.cspPolicy.textContent = String(data.policy).split("; ").join(";\n");
      log(
        "sandbox",
        "·",
        `CSP applied${data.openai ? " with window.openai shim" : ""}`,
        data.policy,
      );
      break;
    case "loaded":
      log("sandbox", "·", "widget document loaded");
      signals.loaded();
      break;
    case "height":
      if (mounted?.dialect === "openai") setFrameHeight(data.height);
      break;
    case "csp-violation": {
      cspViolations += 1;
      document.documentElement.dataset.harnessCspViolations = String(cspViolations);
      ui.cspCount.textContent = String(cspViolations);
      const item = document.createElement("li");
      item.textContent = `${String(data.directive)} blocked ${String(data.blockedURI)}${data.sample ? ` (${String(data.sample)})` : ""}`;
      ui.cspViolations.append(item);
      byId<HTMLDetailsElement>("csp-panel").open = true;
      recordFailure(`CSP violation: ${String(data.directive)} blocked ${String(data.blockedURI)}`);
      break;
    }
    default:
      recordFailure(`${String(data.kind)}: ${String(data.message)}`);
  }
}

async function mount(current: Display, run: number): Promise<void> {
  if (run !== runId) return;

  await unmount("replaced", false);
  resetFailures();
  log("host", "·", `rendering ${describeDisplay(current)}`);

  const resource = await readResource(current.uri);
  if (run !== runId) return;

  const dialect = view.dialect;
  const frameHost = document.createElement("div");
  frameHost.className = "frame-host";
  const iframe = document.createElement("iframe");
  iframe.title = `Widget ${current.uri}`;
  iframe.setAttribute("sandbox", "allow-scripts allow-same-origin allow-forms");
  iframe.src = host!.sandboxUrl;
  frameHost.append(iframe);
  ui.stage.replaceChildren(frameHost);
  ui.widgetPane.hidden = false;
  ui.widgetSource.textContent = `${current.uri} · ${dialect === "apps" ? "MCP Apps" : "window.openai"} dialect`;

  const sandboxWindow = iframe.contentWindow!;
  const sandboxOrigin = new URL(host!.sandboxUrl).origin;
  const post = (message: unknown) => sandboxWindow.postMessage(message, sandboxOrigin);

  let loaded!: () => void;
  const loadedPromise = new Promise<void>((resolve) => (loaded = resolve));
  let initialized!: () => void;
  const initializedPromise = new Promise<void>((resolve) => (initialized = resolve));

  const bridge = new AppBridge(
    null,
    { name: "mcp-kit-dev-host", version: "1.0.0" },
    {
      serverTools: {},
      serverResources: {},
      logging: {},
      openLinks: {},
      updateModelContext: { text: {} },
      message: { text: {} },
    },
    { hostContext: hostContext(current.tool) as never },
  );
  const target: Mounted = { bridge, frameHost, iframe, dialect, uri: current.uri, post };

  bridge.onsandboxready = () => {
    if (dialect === "openai") {
      log("openai", "→", "init window.openai globals", openaiGlobals(current));
      post({ __devHostOpenai: { op: "init", globals: openaiGlobals(current) } });
    }

    void bridge.sendSandboxResourceReady({
      html: resource.html,
      csp: resource.csp,
      permissions: resource.permissions,
    } as never);
  };
  bridge.oninitialized = () => {
    initialized();
    if (dialect === "apps") sendResult(target, current);
  };
  bridge.onsizechange = ({ height }) => setFrameHeight(height);
  bridge.oncalltool = async (params) =>
    (await callFromWidget(target, params.name, (params.arguments as Json) ?? {})) as never;
  bridge.onreadresource = async (params) =>
    (await rpc("resources/read", { uri: params.uri })) as never;
  bridge.onopenlink = async ({ url }) => {
    window.open(url, "_blank", "noopener,noreferrer");

    return {};
  };
  // AppBridge exposes a request handler, not an EventTarget.
  // oxlint-disable-next-line unicorn/prefer-add-event-listener
  bridge.onmessage = async () => ({});
  bridge.onupdatemodelcontext = async () => ({});
  bridge.onrequestdisplaymode = async ({ mode }) => {
    setMode(pick<Mode>(mode, ["inline", "fullscreen", "pip"], view.mode));

    return { mode: view.mode };
  };
  bridge.onrequestteardown = () => void teardown("requested by the widget");
  bridge.onloggingmessage = ({ level, data }) => log("apps", "←", `log ${level}`, data);

  const listener = (event: MessageEvent) => {
    if (event.source !== sandboxWindow || event.origin !== sandboxOrigin) return;

    const data = event.data as Json | null;
    if (!data || typeof data !== "object") return;
    if (data.__devHostSandbox) return handleSandbox(data.__devHostSandbox as Json, { loaded });
    if (data.__devHostOpenai) return void handleOpenai(data.__devHostOpenai as never);
    if (data.jsonrpc !== "2.0") return;

    log("apps", "←", describe(data), data);
    transport.onmessage?.(data as BridgeMessage);
  };
  const transport: BridgeTransport = {
    async start() {
      window.addEventListener("message", listener);
    },
    async send(message) {
      log("apps", "→", describe(message), message);
      post(message);
    },
    async close() {
      window.removeEventListener("message", listener);
      transport.onclose?.();
    },
  };

  mounted = target;
  applyFrameLayout();
  await bridge.connect(transport);

  await withTimeout(loadedPromise, "the widget document never finished loading");
  if (dialect === "apps")
    await withTimeout(
      initializedPromise,
      "the widget never sent ui/notifications/initialized (MCP Apps dialect)",
    );
  await delay(SETTLE_MS);
}

async function teardown(reason: string): Promise<void> {
  await unmount(reason, true);
  const placeholder = document.createElement("div");
  placeholder.className = "placeholder";
  placeholder.textContent = "Widget torn down. Reload widget to mount it again.";
  ui.stage.replaceChildren(placeholder);
}

// ---- tool form ----

function schemaType(schema: JsonSchema): string | undefined {
  return Array.isArray(schema.type) ? schema.type.find((type) => type !== "null") : schema.type;
}

function renderFields(tool: Tool, values: Json): void {
  const schema = tool.inputSchema ?? {};
  const required = new Set(schema.required ?? []);
  ui.toolFields.replaceChildren();

  const properties = Object.entries(schema.properties ?? {});
  if (properties.length === 0) {
    const none = document.createElement("p");
    none.className = "muted";
    none.textContent = "This tool takes no arguments.";
    ui.toolFields.append(none);
  }

  for (const [name, declared] of properties) {
    const property = flattenProperty(schema, declared) ?? {
      title: declared.title,
      description: declared.description,
      default: declared.default,
    };
    const id = `field-${name}`;
    const type = schemaType(property);
    const value = values[name] ?? property.default;
    const wrapper = document.createElement("label");
    wrapper.className = "field";
    wrapper.htmlFor = id;
    const title = document.createElement("span");
    title.textContent = `${property.title ?? name}${required.has(name) ? " (required)" : ""}`;

    let input: HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;
    if (property.enum) {
      const select = document.createElement("select");
      if (!required.has(name) || property.nullable) select.append(new Option("(not set)", ""));
      for (const option of property.enum)
        select.append(new Option(String(option), JSON.stringify(option)));
      select.value = value === undefined ? "" : JSON.stringify(value);
      input = select;
    } else if (type === "boolean") {
      const checkbox = document.createElement("input");
      checkbox.type = "checkbox";
      checkbox.checked = value === true;
      wrapper.classList.add("checkbox");
      input = checkbox;
    } else if (type === "number" || type === "integer") {
      const number = document.createElement("input");
      number.type = "number";
      number.step = type === "integer" ? "1" : "any";
      if (property.minimum !== undefined) number.min = String(property.minimum);
      if (property.maximum !== undefined) number.max = String(property.maximum);
      number.value = typeof value === "number" ? String(value) : "";
      input = number;
    } else if (type === "string") {
      const text = document.createElement("input");
      text.type = "text";
      text.value = typeof value === "string" ? value : "";
      input = text;
    } else {
      const area = document.createElement("textarea");
      area.rows = 3;
      area.placeholder = "JSON";
      area.value = value === undefined ? "" : JSON.stringify(value, null, 2);
      input = area;
    }

    input.id = id;
    input.name = name;
    input.dataset.kind = property.enum ? "enum" : (type ?? "json");
    if (property.nullable) input.dataset.nullable = "true";
    if (required.has(name)) input.setAttribute("aria-required", "true");
    if (input instanceof HTMLInputElement && input.type === "checkbox")
      wrapper.append(input, " ", title);
    else wrapper.append(title, input);
    if (property.description) {
      const hint = document.createElement("span");
      hint.className = "muted";
      hint.id = `${id}-hint`;
      hint.textContent = property.description;
      input.setAttribute("aria-describedby", hint.id);
      wrapper.append(hint);
    }

    ui.toolFields.append(wrapper);
  }

  updateArgsPreview();
}

function collectArgs(): { args: Json; invalid?: HTMLElement; message?: string } {
  const required = new Set(selectedTool?.inputSchema?.required ?? []);
  const args: Json = {};
  for (const element of ui.toolFields.querySelectorAll<
    HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement
  >("[name]")) {
    element.removeAttribute("aria-invalid");
    const kind = element.dataset.kind;
    const raw = element.value.trim();
    if (kind === "boolean") {
      args[element.name] = (element as HTMLInputElement).checked;
      continue;
    }

    if (raw === "") {
      // A required nullable field left empty sends null; an optional one is omitted.
      if (required.has(element.name) && element.dataset.nullable) {
        args[element.name] = null;
        continue;
      }

      if (required.has(element.name)) {
        element.setAttribute("aria-invalid", "true");

        return { args, invalid: element, message: `${element.name} is required` };
      }

      continue;
    }

    try {
      if (kind === "number" || kind === "integer") {
        const number = Number(raw);
        if (!Number.isFinite(number) || (kind === "integer" && !Number.isInteger(number)))
          throw new Error();

        args[element.name] = number;
      } else if (kind === "string") {
        args[element.name] = element.value;
      } else {
        args[element.name] = JSON.parse(raw);
      }
    } catch {
      element.setAttribute("aria-invalid", "true");

      return { args, invalid: element, message: `${element.name} is not a valid ${kind}` };
    }
  }

  return { args };
}

function updateArgsPreview(): void {
  const { args, message } = collectArgs();
  ui.toolArgs.textContent = message ? `(${message})` : JSON.stringify(args, null, 2);
  const scopes = host?.scopes.filter((scope) => checkedScopes.has(scope)) ?? [];
  ui.toolScopes.textContent = `Signed with scope: ${scopes.join(" ") || "(none)"}`;
}

function showTool(tool: Tool, values: Json): void {
  selectedTool = tool;
  ui.start.hidden = true;
  ui.toolPane.hidden = false;
  ui.toolHeading.textContent = tool.title ? `${tool.title} (${tool.name})` : tool.name;
  ui.toolDescription.textContent = tool.description ?? "";
  ui.toolOutcome.replaceChildren();
  renderFields(tool, values);
  markCurrent();
}

function block(title: string, value: unknown): HTMLElement {
  const section = document.createElement("section");
  const heading = document.createElement("h3");
  heading.textContent = title;
  const pre = document.createElement("pre");
  pre.textContent = JSON.stringify(value, null, 2) ?? "undefined";
  section.append(heading, pre);

  return section;
}

function showOutcome(outcome: { result?: Json; error?: RpcError }): void {
  ui.toolOutcome.replaceChildren();
  if (outcome.error) {
    const error = document.createElement("div");
    error.className = "outcome-error";
    error.setAttribute("role", "alert");
    error.dataset.outcome = "refused";
    error.textContent = `Call failed: ${outcome.error.message}\nScope sent: ${outcome.error.scope || "(none)"}`;
    ui.toolOutcome.append(error);

    return;
  }

  const result = outcome.result ?? {};
  const status = document.createElement("p");
  status.dataset.outcome = result.isError ? "tool-error" : "ok";
  status.className = result.isError ? "outcome-error" : "muted";
  status.textContent = result.isError ? "The tool returned isError: true." : "Call succeeded.";
  ui.toolOutcome.append(
    status,
    block("structuredContent", result.structuredContent ?? null),
    block("_meta", result._meta ?? null),
    block("content", result.content ?? []),
  );
  const raw = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent = "Raw result";
  raw.append(summary, block("result", result));
  ui.toolOutcome.append(raw);
}

// ---- runs ----

function markCurrent(): void {
  for (const button of ui.scenarioList.querySelectorAll<HTMLButtonElement>("button"))
    button.setAttribute("aria-current", String(button.dataset.scenario === view.scenario));
  for (const button of ui.toolList.querySelectorAll<HTMLButtonElement>("button"))
    button.setAttribute(
      "aria-current",
      String(!view.scenario && button.dataset.tool === view.tool),
    );
}

async function guarded(task: (run: number) => Promise<void>): Promise<void> {
  const run = ++runId;
  setState("loading");
  try {
    await task(run);
    if (run === runId) setState("ready");
  } catch (error) {
    if (run !== runId) return;

    const message = error instanceof Error ? error.message : String(error);
    log("host", "!", `error: ${message}`);
    setState("error", message);
  }
}

function runScenario(scenario: Scenario): Promise<void> {
  view.scenario = scenario.id;
  view.tool = "tool" in scenario ? scenario.tool : undefined;
  updateUrl();
  markCurrent();

  return guarded(async (run) => {
    resetFailures();
    if ("uri" in scenario) {
      ui.start.hidden = true;
      ui.toolPane.hidden = true;
      display = { uri: scenario.uri, input: {}, result: scenario.result };
      log("host", "·", `scenario ${scenario.id}: canned result, no tool call`);
      await mount(display, run);

      return;
    }

    const tool = tools.find((candidate) => candidate.name === scenario.tool);
    if (!tool)
      throw new HostError(`scenario ${scenario.id}: tool ${scenario.tool} is not in tools/list`);

    const args = scenario.args ?? {};
    showTool(tool, args);
    let result: Json;
    try {
      result = await rpc("tools/call", { name: tool.name, arguments: args });
    } catch (error) {
      showOutcome({ error: error as RpcError });
      throw error;
    }

    if (run !== runId) return;

    showOutcome({ result });
    const uri = resourceUri(tool);
    if (!uri) {
      ui.widgetPane.hidden = true;

      return;
    }

    display = { tool, uri, input: args, result };
    await mount(display, run);
  });
}

function selectTool(tool: Tool): void {
  view.scenario = undefined;
  view.tool = tool.name;
  updateUrl();
  showTool(tool, {});
  ui.toolFields.querySelector<HTMLElement>("[name]")?.focus();
}

function callSelectedTool(): Promise<void> {
  const tool = selectedTool!;
  const { args, invalid, message } = collectArgs();
  if (invalid) {
    showOutcome({ error: new RpcError(message ?? "invalid arguments") });
    invalid.focus();

    return Promise.resolve();
  }

  return guarded(async (run) => {
    let result: Json;
    try {
      result = await rpc("tools/call", { name: tool.name, arguments: args });
    } catch (error) {
      if (run === runId) showOutcome({ error: error as RpcError });

      return;
    }

    if (run !== runId) return;

    showOutcome({ result });
    const uri = resourceUri(tool);
    if (!uri || result.isError) return;

    display = { tool, uri, input: args, result };
    // Same widget already on stage: deliver the new response without remounting.
    if (mounted && mounted.uri === uri) {
      sendResult(mounted, display);

      return;
    }

    await mount(display, run);
  });
}

function remount(reason: string): Promise<void> {
  return guarded(async (run) => {
    log(
      "host",
      "·",
      `${reason}: re-reading tools and widget, replaying the last result (no tool call)`,
    );
    await loadTools();
    if (selectedTool) {
      const fresh = tools.find((tool) => tool.name === selectedTool!.name);
      if (fresh) selectedTool = fresh;
    }

    if (display) await mount(display, run);
  });
}

// ---- rendering ----

function renderScopes(): void {
  ui.scopeList.replaceChildren();
  for (const scope of host!.scopes) {
    const label = document.createElement("label");
    label.className = "field checkbox";
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = checkedScopes.has(scope);
    box.dataset.scope = scope;
    box.addEventListener("change", () => {
      if (box.checked) checkedScopes.add(scope);
      else checkedScopes.delete(scope);
      log(
        "host",
        "·",
        `scopes for next call: ${host!.scopes.filter((s) => checkedScopes.has(s)).join(" ") || "(none)"}`,
      );
      updateArgsPreview();
    });
    label.append(box, ` ${scope}`);
    ui.scopeList.append(label);
  }
}

function renderScenarios(): void {
  ui.scenarioList.replaceChildren();
  ui.scenarioEmpty.hidden = host!.scenarios.length > 0;
  for (const scenario of host!.scenarios) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.scenario = scenario.id;
    button.textContent = scenario.label ?? scenario.id;
    const hint = document.createElement("span");
    hint.className = "hint";
    hint.textContent = "tool" in scenario ? `calls ${scenario.tool}` : `canned · ${scenario.uri}`;
    button.append(hint);
    button.addEventListener("click", () => void runScenario(scenario));
    item.append(button);
    ui.scenarioList.append(item);
  }
}

function renderToolList(): void {
  const filter = ui.toolFilter.value.trim().toLowerCase();
  ui.toolList.replaceChildren();
  for (const tool of tools) {
    if (
      filter &&
      !tool.name.toLowerCase().includes(filter) &&
      !tool.title?.toLowerCase().includes(filter)
    )
      continue;

    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.dataset.tool = tool.name;
    button.textContent = tool.title ?? tool.name;
    if (resourceUri(tool)) {
      const hint = document.createElement("span");
      hint.className = "hint";
      hint.textContent = "has widget";
      button.append(hint);
    }

    button.addEventListener("click", () => selectTool(tool));
    item.append(button);
    ui.toolList.append(item);
  }

  markCurrent();
}

function showGettingStarted(): void {
  ui.start.hidden = false;
  ui.startAction.hidden = true;
  const [scenario] = host!.scenarios;
  const [tool] = tools;
  if (scenario) {
    ui.startText.textContent =
      "Run a saved scenario, or pick a tool on the left to fill in its arguments.";
    ui.startAction.textContent = `Run ${scenario.label ?? scenario.id}`;
    // Replace the previous selection's action rather than accumulating listeners.
    // oxlint-disable-next-line unicorn/prefer-add-event-listener
    ui.startAction.onclick = () => void runScenario(scenario);
    ui.startAction.hidden = false;
  } else if (tool) {
    ui.startText.textContent = "Pick a tool on the left to fill in its arguments and call it.";
    ui.startAction.textContent = `Open ${tool.title ?? tool.name}`;
    // Replace the previous selection's action rather than accumulating listeners.
    // oxlint-disable-next-line unicorn/prefer-add-event-listener
    ui.startAction.onclick = () => selectTool(tool);
    ui.startAction.hidden = false;
  } else {
    ui.startText.textContent = "The connector lists no tools.";
  }
}

function setConnected(mcpUrl: string | undefined): void {
  ui.connection.textContent = mcpUrl ? `connected · ${mcpUrl}` : "waiting for connector";
  ui.connection.classList.toggle("connected", Boolean(mcpUrl));
}

async function route(): Promise<void> {
  routed = true;
  await guarded(async () => {
    await loadTools();
  });
  if (document.documentElement.dataset.harnessState === "error") {
    routed = false;

    return;
  }

  if (view.scenario) {
    const scenario = host!.scenarios.find((candidate) => candidate.id === view.scenario);
    if (!scenario) {
      setState("error", `unknown scenario "${view.scenario}"`);

      return;
    }

    await runScenario(scenario);

    return;
  }

  if (view.tool) {
    const tool = tools.find((candidate) => candidate.name === view.tool);
    if (!tool) {
      setState("error", `unknown tool "${view.tool}"`);

      return;
    }

    selectTool(tool);

    return;
  }

  showGettingStarted();
}

// ---- controls ----

function bindControls(): void {
  ui.theme.value = view.theme;
  if (![...ui.width.options].some((option) => option.value === String(view.width)))
    ui.width.append(new Option(`${view.width} px`, String(view.width)));
  ui.width.value = String(view.width);
  ui.mode.value = view.mode;
  ui.dialect.value = view.dialect;

  ui.toolFilter.addEventListener("input", renderToolList);
  ui.toolFields.addEventListener("input", updateArgsPreview);
  ui.toolFields.addEventListener("change", updateArgsPreview);
  ui.toolForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void callSelectedTool();
  });
  ui.logClear.addEventListener("click", () => {
    ui.log.replaceChildren();
    logCount = 0;
    ui.logCount.textContent = "0";
  });

  ui.theme.addEventListener("change", () => {
    view.theme = ui.theme.value === "dark" ? "dark" : "light";
    document.documentElement.dataset.theme = view.theme;
    updateUrl();
    if (!mounted) return;

    log(mounted.dialect, "→", `theme ${view.theme}`);
    if (mounted.dialect === "apps")
      void mounted.bridge.sendHostContextChange({
        theme: view.theme,
        styles: { variables: STYLE_VARIABLES[view.theme] },
      } as never);
    else mounted.post({ __devHostOpenai: { op: "set_globals", globals: { theme: view.theme } } });
  });
  ui.width.addEventListener("change", () => {
    view.width = Number(ui.width.value);
    updateUrl();
    applyFrameLayout();
    if (mounted?.dialect === "apps")
      void mounted.bridge.sendHostContextChange({
        containerDimensions: { width: view.width, maxHeight: 4000 },
      });
  });
  ui.mode.addEventListener("change", () =>
    setMode(pick<Mode>(ui.mode.value, ["inline", "fullscreen", "pip"], "inline")),
  );
  ui.dialect.addEventListener("change", () => {
    view.dialect = ui.dialect.value === "openai" ? "openai" : "apps";
    updateUrl();
    if (display) void guarded((run) => mount(display!, run));
  });
  ui.reloadWidget.addEventListener("click", () => {
    if (display) void guarded((run) => mount(display!, run));
  });
  ui.replay.addEventListener("click", () => {
    if (!mounted || !display) return;

    log(mounted.dialect, "→", `replay ${describeDisplay(display)} (no tool call)`);
    sendResult(mounted, display);
  });
  ui.teardown.addEventListener("click", () => void teardown("teardown button"));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && view.mode !== "inline") setMode("inline");
  });
}

function listen(): void {
  const events = new EventSource("/api/events");
  events.addEventListener("message", (event) => {
    const message = JSON.parse(String(event.data)) as { type?: string; mcpUrl?: string };
    if (message.type === "connected") {
      host!.connected = true;
      host!.mcpUrl = message.mcpUrl;
      setConnected(message.mcpUrl);
      log("host", "·", `connector at ${message.mcpUrl}`);
      if (!routed) void route();
      else void remount("connector restarted");
    } else if (message.type === "reload" && routed) {
      void remount("reload requested");
    }
  });
  // A connect() broadcast can land before the stream opens; resync from the state endpoint.
  events.addEventListener("open", async () => {
    const state = (await fetch("/api/state")
      .then((response) => response.json())
      .catch(() => undefined)) as HostState | undefined;
    if (!state?.connected || routed) return;

    host!.connected = true;
    host!.mcpUrl = state.mcpUrl;
    setConnected(state.mcpUrl);
    void route();
  });
}

async function main(): Promise<void> {
  resetFailures();
  setState("loading");
  document.documentElement.dataset.theme = view.theme;
  updateUrl();
  bindControls();

  const response = await fetch("/api/state");
  if (!response.ok) throw new HostError(`/api/state failed with HTTP ${response.status}`);

  host = (await response.json()) as HostState;
  checkedScopes = new Set(host.scopes);
  renderScopes();
  renderScenarios();
  listen();
  log("host", "·", `issuer ${host.issuer} · subject ${host.subject}`);

  if (!host.connected) return;

  setConnected(host.mcpUrl);
  await route();
}

main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : String(error);
  log("host", "!", `error: ${message}`);
  setState("error", message);
});
