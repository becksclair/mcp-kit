import express from "express";
import type { RequestHandler, Response, Router } from "express";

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
  entryAssets: string[];
}

function entryFamily(filename: string): string | undefined {
  // Matches hashed asset names like `assets/index-Ab12Cd34.js` or `main-0123abcd.css`.
  const match = /^(.*)-[A-Za-z0-9_-]{6,}\.(js|css)$/.exec(filename);
  if (!match) return undefined;

  return `${match[1]}.${match[2]}`;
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
  const family = entryFamily(normalized);
  if (!family) return undefined;

  return entryAssets.find((entry) => {
    const cleanEntry = entry.replace(/^\/+/, "");
    return cleanEntry !== normalized && entryFamily(cleanEntry) === family;
  });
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

function allowCrossOriginAsset(res: Response): void {
  res.setHeader("Cross-Origin-Resource-Policy", "cross-origin");
  res.setHeader("Access-Control-Allow-Origin", "*");
}

/**
 * Express router serving public widget build assets with cross-origin headers: stale entry-asset
 * requests are remapped to the current build with `Cache-Control: no-cache`, while current hashed
 * files are served as immutable for 1 year.
 */
export function serveWidgetAssets(options: ServeWidgetAssetsOptions): Router {
  const router = express.Router();

  const remapEntry: RequestHandler = (req, res, next) => {
    if (req.method !== "GET" && req.method !== "HEAD") {
      next();
      return;
    }

    const current = currentEntryAssetFor(req.path, options.entryAssets);
    if (!current) {
      next();
      return;
    }

    allowCrossOriginAsset(res);
    res.setHeader("Cache-Control", "no-cache");
    res.sendFile(current, { root: options.assetDir, cacheControl: false });
  };

  router.use(remapEntry);
  router.use(
    express.static(options.assetDir, {
      immutable: true,
      maxAge: "1y",
      fallthrough: false,
      setHeaders: allowCrossOriginAsset,
    }),
  );

  return router;
}
