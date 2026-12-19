import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { posix } from "node:path";

const ALLOWED_PACKAGE_FILES = [
  /^plugin\.json$/,
  /^\.(?:codex|cursor|claude)-plugin\/plugin\.json$/,
  /^\.?mcp\.json$/,
  /^skills\/[a-z0-9][a-z0-9-]{0,63}\/SKILL\.md$/,
  /^skills\/[a-z0-9][a-z0-9-]{0,63}\/references\/[^/.][^/]*\.(?:md|txt|json)$/i,
  /^commands\/(?:[^/.][^/]*\/)*[^/.][^/]*\.(?:md|mdc|markdown|txt)$/i,
  /^rules\/(?:[^/.][^/]*\/)*[^/.][^/]*\.(?:md|mdc|markdown)$/i,
  /^assets\/[^/.][^/]*\.(?:png|jpe?g|webp|svg)$/i,
];

export function isAllowedMarketplaceFile(entryPath: string) {
  if (
    !entryPath ||
    entryPath.includes("\\") ||
    entryPath.startsWith("/") ||
    /[\r\n\0]/.test(entryPath)
  )
    return false;

  const normalized = posix.normalize(entryPath);
  if (normalized !== entryPath || normalized === "." || normalized.startsWith("../")) return false;

  return ALLOWED_PACKAGE_FILES.some((pattern) => pattern.test(normalized));
}

export type BundleFiles = ReadonlyMap<string, Buffer>;
export const jsonBytes = (value: unknown) => Buffer.from(JSON.stringify(value, null, 2) + "\n");

const SEMVER_PATTERN =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*)?$/;

export function validateVersion(
  version: unknown,
  allowPrerelease = false,
): asserts version is string {
  assert(typeof version === "string" && SEMVER_PATTERN.test(version), "Invalid semver version");
  assert(
    allowPrerelease || !version.includes("-"),
    "Prerelease version requires --allow-prerelease",
  );
}

function parts(version: string) {
  const [core, ...suffix] = version.split("-");
  return {
    core: core!.split(".").map(BigInt),
    pre: suffix.length ? suffix.join("-").split(".") : undefined,
  };
}

export function compareVersions(left: string, right: string) {
  const a = parts(left),
    b = parts(right);
  for (const [i, n] of a.core.entries()) {
    if (n !== b.core[i]) return n > b.core[i]! ? 1 : -1;
  }
  if (!a.pre || !b.pre) return Number(!a.pre) - Number(!b.pre);

  for (const [i, x] of a.pre.entries()) {
    const y = b.pre[i];
    if (y === undefined) return 1;
    if (x === y) continue;

    const nx = /^\d+$/.test(x),
      ny = /^\d+$/.test(y);
    if (nx !== ny) return nx ? -1 : 1;
    if (nx && BigInt(x) === BigInt(y)) continue;

    return (nx ? BigInt(x) > BigInt(y) : x > y) ? 1 : -1;
  }
  return a.pre.length - b.pre.length;
}

export function nextPatch(version: string, allowPrerelease = false) {
  const parsed = parts(version);
  const [major, minor, patch] = parsed.core;
  if (parsed.pre) {
    if (!allowPrerelease) return `${major}.${minor}.${patch}`;

    const nextPre = [...parsed.pre];
    const last = nextPre.at(-1)!;
    if (/^(?:0|[1-9]\d*)$/.test(last)) nextPre[nextPre.length - 1] = String(BigInt(last) + 1n);
    else nextPre.push("1");

    return `${major}.${minor}.${patch}-${nextPre.join(".")}`;
  }

  return `${major}.${minor}.${patch! + 1n}`;
}

export function contentDigest(files: BundleFiles) {
  const hash = createHash("sha256");
  for (const path of [...files.keys()].filter(isAllowedMarketplaceFile).toSorted()) {
    let bytes = files.get(path)!;
    if (path === "plugin.json") {
      const manifest = JSON.parse(bytes.toString());
      delete manifest.version;
      bytes = jsonBytes(manifest);
    }
    // Frame names and lengths so binary assets cannot blur file boundaries.
    hash.update(JSON.stringify([path, bytes.length])).update(bytes);
  }
  return "sha256:" + hash.digest("hex");
}

export function assertTransport(server: Record<string, unknown>) {
  assert(
    server && typeof server.url === "string" && /^https?:$/.test(new URL(server.url).protocol),
    "Invalid server URL",
  );
  assert(
    server.type === undefined || server.type === "streamable-http",
    "Expected streamable-http",
  );
  assert(
    Object.keys(server).every((key) => ["type", "url", "headers"].includes(key)),
    "Unknown Codex server field",
  );

  if (server.headers !== undefined) {
    assert(
      server.headers &&
        typeof server.headers === "object" &&
        !Array.isArray(server.headers) &&
        Object.values(server.headers).every((v) => typeof v === "string"),
      "Invalid headers",
    );
  }
}

export function prepareMarketplaceBundle(input: BundleFiles, allowPrerelease = false) {
  const files = new Map([...input].filter(([path]) => isAllowedMarketplaceFile(path)));
  const bytes = files.get("plugin.json");

  assert(bytes, "Missing plugin.json");

  const manifest = JSON.parse(bytes.toString());
  const { name, version, description } = manifest;

  assert(
    typeof name === "string" && /^[a-z0-9]+(?:[.-][a-z0-9]+)*$/.test(name),
    "Invalid plugin name",
  );

  validateVersion(version, allowPrerelease);
  const ui = manifest.extensions?.["com.openai"]?.interface ?? {};
  for (const icon of [ui.logo, ui.composerIcon]) {
    if (typeof icon === "string" && icon.startsWith("./"))
      assert(files.has(icon.slice(2)), `Missing referenced icon: ${icon}`);
  }

  assert(files.has("mcp.json") || files.has(".mcp.json"), "Missing mcp.json");

  for (const path of ["mcp.json", ".mcp.json"]) {
    const config = files.get(path);
    if (!config) continue;

    const mcp = JSON.parse(config.toString());

    assert(
      mcp.mcpServers &&
        typeof mcp.mcpServers === "object" &&
        !Array.isArray(mcp.mcpServers) &&
        Object.keys(mcp.mcpServers).length,
      "Missing mcpServers",
    );

    for (const [key, server] of Object.entries<Record<string, unknown>>(mcp.mcpServers)) {
      const auth = mcp.mcpServers[key].extensions?.["com.openai"]?.auth;
      if (auth !== undefined) {
        const overseer = ((manifest.extensions ??= {}).overseer ??= {});
        overseer.mcpAuth = { ...overseer.mcpAuth, [key]: auth };
      }
      delete server.extensions;
      assertTransport(server);
    }
    files.set(path, jsonBytes(mcp));
  }
  files.set("plugin.json", jsonBytes(manifest));
  return {
    name,
    version,
    manifest,
    files,
    contentDigest: contentDigest(files),
    description: description ?? ui.shortDescription ?? name,
    displayName: ui.displayName?.trim() || name,
    shortDescription: ui.shortDescription?.trim() || description || name,
    category: ui.category?.trim() || undefined,
  };
}
