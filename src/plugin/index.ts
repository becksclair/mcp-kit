// Plugin archive packer. Source-shipped and Bun-only: packages only explicitly listed regular
// files (never symlinks or untracked worktree files), validates shared agent-plugin schema rules,
// writes the gzipped tar archive, and verifies every entry name and byte on read-back.
import assert from "node:assert/strict";
import { lstatSync, readFileSync } from "node:fs";
import { isAbsolute, posix, resolve } from "node:path";

import { validateSkillContracts } from "./skill-validator.js";
import type { SkillValidationOptions } from "./skill-validator.js";
export * from "./skill-validator.js";

const PLUGIN_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json";
const MCP_SCHEMA = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json";
const MAX_SKILL_BYTES = 1024 * 1024;
const FRONTMATTER_PATTERN = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]+)$/;

export type ExtraPluginFile = string | { from: string; to: string };

export interface PluginContext {
  readonly manifest: Record<string, unknown>;
  readonly mcp: Record<string, unknown>;
  readonly server: Record<string, unknown>;
  readonly files: Readonly<Record<string, Buffer>>;
  /** Reads a packed archive entry as UTF-8 text. */
  text(archivePath: string): string;
  /** Reads and parses a packed JSON entry. */
  json<T = unknown>(archivePath: string): T;
  /** Computes the lowercase hex SHA-256 digest of a packed archive entry. */
  sha256(archivePath: string): string;
}

export interface PackPluginOptions {
  /** Base directory for resolving relative paths. Defaults to `process.cwd()`. */
  root?: string;
  /** Path to the plugin manifest file relative to `root`. Defaults to `"plugin.json"`. */
  manifest?: string;
  /** Path to the MCP config file relative to `root`. Defaults to `"mcp.json"`. */
  mcpConfig?: string;
  /** Key under `mcp.mcpServers` (must be the only server key). */
  serverName: string;
  /** Expected `mcp.mcpServers[serverName].url`. */
  expectedUrl: string;
  /** Skill names under `skills/<name>/SKILL.md`. */
  skills: readonly string[];
  /** Relative path to the icon file (e.g. `"assets/icon.png"`). */
  icon: string;
  /** Additional regular files to include in the archive. */
  extraFiles?: readonly ExtraPluginFile[];
  /** Primary `.tar.gz` output path (resolved against `root` when relative). */
  output: string;
  /**
   * Optional second `.tar.gz` output path written with per-server `extensions` removed from
   * `mcp.json`, for clients whose Streamable HTTP parser rejects per-server extensions.
   */
  strippedExtensionsOutput?: string;
  skillValidation?: Omit<SkillValidationOptions, "skills">;
  /** Optional product-specific assertions executed after shared schema checks and before packing. */
  assert?: (context: PluginContext) => void | Promise<void>;
}

export interface PackPluginResult {
  /** Output paths written and byte-verified, in order. */
  readonly outputs: readonly string[];
  /** Entries written to the primary archive (`archivePath -> bytes`). */
  readonly files: Readonly<Record<string, Buffer>>;
}

function asRecord(value: unknown, label: string): Record<string, unknown> {
  assert(
    value !== null && typeof value === "object" && !Array.isArray(value),
    `Expected an object at ${label}`,
  );

  return value as Record<string, unknown>;
}

function validateArchivePath(entryPath: string): string {
  assert(entryPath.length > 0, "Archive entry path must not be empty");
  assert(!entryPath.includes("\\"), `Archive entry path must use forward slashes: ${entryPath}`);
  assert(!entryPath.startsWith("/"), `Archive entry path must be relative: ${entryPath}`);

  const normalized = posix.normalize(entryPath);

  assert(
    normalized === entryPath && normalized !== "." && !normalized.startsWith("../"),
    `Archive entry path must be normalized and stay inside the archive: ${entryPath}`,
  );

  return normalized;
}

function resolvePath(root: string, path: string): string {
  return isAbsolute(path) ? path : resolve(root, path);
}

async function writeAndVerify(outputPath: string, inputs: Record<string, Buffer>): Promise<void> {
  const archive = new Bun.Archive(inputs, { compress: "gzip" });

  await Bun.write(outputPath, await archive.bytes());
  const entries = await new Bun.Archive(await Bun.file(outputPath).bytes()).files();

  assert.deepEqual([...entries.keys()].toSorted(), Object.keys(inputs).toSorted());

  for (const [entryPath, entry] of entries) {
    const expected = inputs[entryPath];

    assert(expected !== undefined, `Unexpected entry in archive: ${entryPath}`);
    assert(expected.equals(await entry.bytes()), `Byte mismatch for archive entry ${entryPath}`);
  }
}

/**
 * Validates plugin metadata and skills, packs only explicitly listed regular files (rejecting
 * symlinks) into a `.tar.gz` archive, and reads the archive back to verify every entry byte-for-byte.
 */
export async function packPlugin(options: PackPluginOptions): Promise<PackPluginResult> {
  const root = resolve(options.root ?? process.cwd());
  const manifestPath = options.manifest ?? "plugin.json";
  const mcpConfigPath = options.mcpConfig ?? "mcp.json";
  const files: Record<string, Buffer> = {};

  function include(archivePath: string, sourcePath = archivePath): Buffer {
    const cleanEntry = validateArchivePath(archivePath);

    assert(!(cleanEntry in files), `Duplicate archive entry: ${cleanEntry}`);

    const fullPath = resolvePath(root, sourcePath);

    assert(lstatSync(fullPath).isFile(), `Expected a regular file at ${sourcePath}`);

    files[cleanEntry] = readFileSync(fullPath);

    return files[cleanEntry];
  }

  const manifest = asRecord(
    JSON.parse(include("plugin.json", manifestPath).toString("utf8")),
    "plugin.json",
  );
  const mcp = asRecord(JSON.parse(include("mcp.json", mcpConfigPath).toString("utf8")), "mcp.json");

  assert.equal(manifest.$schema, PLUGIN_SCHEMA);
  assert.equal(mcp.$schema, MCP_SCHEMA);

  const mcpServers = asRecord(mcp.mcpServers, "mcp.json mcpServers");

  assert.deepEqual(Object.keys(mcpServers), [options.serverName]);

  const server = asRecord(
    mcpServers[options.serverName],
    `mcp.json mcpServers.${options.serverName}`,
  );

  assert.equal(server.type, "streamable-http");
  assert.equal(server.url, options.expectedUrl);

  const serverExtensions = asRecord(
    server.extensions,
    `mcp.json mcpServers.${options.serverName}.extensions`,
  );
  const serverOpenAi = asRecord(
    serverExtensions["com.openai"],
    `mcp.json mcpServers.${options.serverName}.extensions["com.openai"]`,
  );
  const serverAuth = asRecord(
    serverOpenAi.auth,
    `mcp.json mcpServers.${options.serverName}.extensions["com.openai"].auth`,
  );

  assert.equal(serverAuth.type, "oauth");

  const manifestExtensions = asRecord(manifest.extensions, "plugin.json extensions");
  const manifestOpenAi = asRecord(
    manifestExtensions["com.openai"],
    'plugin.json extensions["com.openai"]',
  );
  const ui = asRecord(manifestOpenAi.interface, 'plugin.json extensions["com.openai"].interface');

  assert(
    typeof ui.shortDescription === "string" &&
      ui.shortDescription.trim().length > 0 &&
      ui.shortDescription.length <= 30,
    "plugin.json interface.shortDescription must be a non-empty string of at most 30 characters",
  );

  const iconEntry = validateArchivePath(options.icon);

  assert.equal(ui.logo, `./${iconEntry}`);
  assert.equal(ui.composerIcon, ui.logo);

  include(iconEntry);

  const seenSkills = new Set<string>();
  for (const name of options.skills) {
    assert(
      name.length > 0 &&
        !name.includes("/") &&
        !name.includes("\\") &&
        name !== "." &&
        name !== "..",
      `Invalid skill name: ${name}`,
    );
    assert(!seenSkills.has(name), `Duplicate skill name: ${name}`);

    seenSkills.add(name);

    const skillPath = `skills/${name}/SKILL.md`;
    const source = include(skillPath);

    assert(source.length <= MAX_SKILL_BYTES, `Skill exceeds 1 MiB limit: ${skillPath}`);

    const match = FRONTMATTER_PATTERN.exec(source.toString("utf8"));

    assert(match && match[1] !== undefined && match[2] !== undefined && match[2].trim(), skillPath);

    const metadata = asRecord(Bun.YAML.parse(match[1]), `${skillPath} frontmatter`);

    assert.equal(metadata.name, name, skillPath);
    assert(
      typeof metadata.description === "string" && metadata.description.trim().length > 0,
      `Skill frontmatter description must be non-empty: ${skillPath}`,
    );
  }

  for (const extra of options.extraFiles ?? []) {
    if (typeof extra === "string") {
      include(extra);
    } else {
      include(extra.to, extra.from);
    }
  }

  if (options.skillValidation) {
    const skills = Object.fromEntries(
      Object.entries(files)
        .filter(([path]) => path.startsWith("skills/") && path.endsWith(".md"))
        .map(([path, data]) => [path, data.toString()]),
    );
    validateSkillContracts({ ...options.skillValidation, skills });
  }

  const getFile = (archivePath: string): Buffer => {
    const data = files[archivePath];

    assert(data !== undefined, `Archive entry not included: ${archivePath}`);

    return data;
  };

  if (options.assert) {
    await options.assert({
      manifest,
      mcp,
      server,
      files,
      text: (archivePath) => getFile(archivePath).toString("utf8"),
      json: <T = unknown>(archivePath: string) =>
        JSON.parse(getFile(archivePath).toString("utf8")) as T,
      sha256: (archivePath) =>
        new Bun.CryptoHasher("sha256").update(getFile(archivePath)).digest("hex"),
    });
  }

  const outputs: string[] = [];
  const primaryOutput = resolvePath(root, options.output);

  await writeAndVerify(primaryOutput, files);
  outputs.push(options.output);

  if (options.strippedExtensionsOutput) {
    const strippedServer = { ...server };

    delete strippedServer.extensions;
    const strippedMcp = {
      ...mcp,
      mcpServers: { [options.serverName]: strippedServer },
    };
    const strippedOutput = resolvePath(root, options.strippedExtensionsOutput);

    await writeAndVerify(strippedOutput, {
      ...files,
      "mcp.json": Buffer.from(JSON.stringify(strippedMcp, null, 2) + "\n"),
    });
    outputs.push(options.strippedExtensionsOutput);
  }

  return { outputs, files };
}
