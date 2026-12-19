import { readFileSync, realpathSync, statSync } from "node:fs";
import { basename, resolve, sep } from "node:path";
import express from "express";
import type { RequestHandler, Response, Router } from "express";

export const WIDGET_MIME_TYPE = "text/html;profile=mcp-app";

export interface WidgetMetaOptions {
  /** Public origin hosting the widget's static assets (and allowed connect/resource domains). */
  publicBaseUrl: string | URL;
  /** Additional origins allowed in `connectDomains`. */
  extraConnectDomains?: string[];
  /** Additional origins allowed in `resourceDomains`. */
  extraResourceDomains?: string[];
  /** Hint whether host should draw a frame border around the widget. Defaults to `false`. */
  prefersBorder?: boolean;
}

export interface ServeWidgetAssetsOptions {
  /** Absolute directory holding built widget assets (e.g. `dist-ui`). */
  assetDir: string;
  /** Current hashed entry asset paths relative to `assetDir` (e.g. `["assets/index-abc123.js"]`). */
  entryAssets: readonly string[] | (() => readonly string[]);
}

export interface CreateWidgetHtmlLoaderOptions {
  filePath: string;
  liveReload?: boolean;
  transform?: (html: string) => string;
}

export interface BuildUiResourceOptions {
  uri: string;
  html: string;
  meta?: Record<string, unknown>;
  mimeType?: string;
}

export interface WidgetUiResource {
  uri: string;
  mimeType: string;
  text: string;
  _meta?: Record<string, unknown>;
}

const HASH_CHAR_RE = /^[A-Za-z0-9_-]+$/;

function* hashSplits(path: string): Generator<string> {
  const dot = path.lastIndexOf(".");
  if (dot === -1) return;

  const stem = path.slice(0, dot);
  const extension = path.slice(dot + 1);
  if (!extension) return;

  for (let index = stem.indexOf("-"); index !== -1; index = stem.indexOf("-", index + 1)) {
    const hash = stem.slice(index + 1);
    if (hash.length >= 6 && HASH_CHAR_RE.test(hash)) {
      yield `${stem.slice(0, index)}.${extension}`;
    }
  }
}

function hasHashSplit(path: string): boolean {
  return !hashSplits(basename(path)).next().done;
}

function entryFamilies(path: string): Set<string> | undefined {
  const dot = path.lastIndexOf(".");
  if (dot === -1) return undefined;

  const extension = path.slice(dot + 1);
  if (extension !== "js" && extension !== "css") return undefined;

  return new Set(hashSplits(path));
}

/**
 * Resolves a stale hashed entry-asset request (from an earlier deploy cached in a host card) to
 * the current build's matching entry file so cards keep loading without a host rescan.
 */
export function currentEntryAssetFor(
  requested: string,
  entryAssets: readonly string[],
): string | undefined {
  const normalized = requested.replace(/^\/+/, "");
  const requestedFamilies = entryFamilies(normalized);
  if (!requestedFamilies || requestedFamilies.size === 0) return undefined;

  let best: { entry: string; familyLength: number; entryLength: number } | undefined;
  for (const entry of entryAssets) {
    const cleanEntry = entry.replace(/^\/+/, "");
    if (cleanEntry === normalized) continue;

    const families = entryFamilies(cleanEntry);
    if (!families) continue;

    let familyLength: number | undefined;
    for (const family of requestedFamilies) {
      if (families.has(family) && (familyLength === undefined || family.length > familyLength)) {
        familyLength = family.length;
      }
    }

    if (familyLength === undefined) continue;

    if (
      !best ||
      familyLength > best.familyLength ||
      (familyLength === best.familyLength && cleanEntry.length < best.entryLength)
    ) {
      best = { entry, familyLength, entryLength: cleanEntry.length };
    }
  }

  return best?.entry;
}

/**
 * Builds dual MCP Apps (`ui`) and ChatGPT (`openai/widget*`) resource metadata with aligned CSP
 * connect and resource domains.
 */
export function buildWidgetMeta(options: WidgetMetaOptions): Record<string, unknown> {
  const origin = new URL(options.publicBaseUrl).origin;
  const connectDomains = [...new Set([origin, ...(options.extraConnectDomains ?? [])])];
  const resourceDomains = [...new Set([origin, ...(options.extraResourceDomains ?? [])])];
  const prefersBorder = options.prefersBorder ?? false;

  return {
    ui: {
      csp: { connectDomains, resourceDomains },
      domain: origin,
      prefersBorder,
    },
    "openai/widgetCSP": {
      connect_domains: connectDomains,
      resource_domains: resourceDomains,
    },
    "openai/widgetDomain": origin,
    "openai/widgetPrefersBorder": prefersBorder,
  };
}

/**
 * Loads widget HTML from disk. Caches the first successful read unless `liveReload` is enabled.
 */
export function createWidgetHtmlLoader(options: CreateWidgetHtmlLoaderOptions): () => string {
  let cached: string | undefined;
  const load = () => {
    const html = readFileSync(options.filePath, "utf8");

    return options.transform ? options.transform(html) : html;
  };

  return () => {
    if (!options.liveReload && cached !== undefined) return cached;

    const html = load();
    if (!options.liveReload) cached = html;

    return html;
  };
}

/**
 * Builds a `ui://` MCP App resource contents value with the default widget MIME type.
 */
export function buildUiResource(options: BuildUiResourceOptions): WidgetUiResource {
  if (!options.uri.startsWith("ui://")) {
    throw new Error("buildUiResource requires a uri starting with ui://");
  }

  return {
    uri: options.uri,
    mimeType: options.mimeType ?? WIDGET_MIME_TYPE,
    text: options.html,
    ...(options.meta ? { _meta: options.meta } : {}),
  };
}

function allowCrossOriginAsset(res: Response): void {
  res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  res.setHeader("Access-Control-Allow-Origin", "*");
}

type AssetLookup = "inside" | "outside" | "missing";

function lookupAssetPath(assetDir: string, requestPath: string): AssetLookup {
  let decoded: string;
  try {
    decoded = decodeURIComponent(requestPath);
  } catch {
    return "outside";
  }

  if (decoded.includes("\0")) return "outside";

  let root: string;
  try {
    root = realpathSync(assetDir);
  } catch {
    return "missing";
  }

  const relative = decoded.replace(/^\/+/, "");
  const candidate = resolve(root, relative);
  if (candidate !== root && !candidate.startsWith(`${root}${sep}`)) return "outside";

  let realCandidate: string;
  try {
    realCandidate = realpathSync(candidate);
  } catch {
    return "missing";
  }

  if (realCandidate !== root && !realCandidate.startsWith(`${root}${sep}`)) return "outside";

  try {
    return statSync(realCandidate).isFile() ? "inside" : "missing";
  } catch {
    return "missing";
  }
}

/**
 * Express router serving public widget build assets with cross-origin headers: stale entry-asset
 * requests are remapped to the current build with `Cache-Control: no-cache`, while current hashed
 * non-HTML files are served as immutable for 1 year and HTML or unhashed files revalidate.
 */
export function serveWidgetAssets(options: ServeWidgetAssetsOptions): Router {
  const router = express.Router();

  router.use((_req, res, next) => {
    allowCrossOriginAsset(res);
    next();
  });

  const remapEntry: RequestHandler = (req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      next();
      return;
    }

    const lookup = lookupAssetPath(options.assetDir, req.path);
    if (lookup === "outside") {
      res.status(404).end();
      return;
    }

    if (lookup === "inside") {
      next();
      return;
    }

    const entryAssets =
      typeof options.entryAssets === "function" ? options.entryAssets() : options.entryAssets;
    const current = currentEntryAssetFor(req.path, entryAssets);
    if (!current) {
      next();
      return;
    }

    if (lookupAssetPath(options.assetDir, current) !== "inside") {
      res.status(404).end();
      return;
    }

    res.setHeader("Cache-Control", "no-cache");
    res.sendFile(current, { root: options.assetDir, cacheControl: false });
  };

  router.use(remapEntry);
  router.use(
    express.static(options.assetDir, {
      cacheControl: false,
      fallthrough: false,
      setHeaders: (res, filePath) => {
        allowCrossOriginAsset(res);
        res.setHeader(
          "Cache-Control",
          hasHashSplit(filePath) && !basename(filePath).toLowerCase().endsWith(".html")
            ? "public, max-age=31536000, immutable"
            : "no-cache",
        );
      },
    }),
  );

  return router;
}
