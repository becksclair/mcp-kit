import assert from "node:assert/strict";
import { execFileSync, execSync, spawnSync } from "node:child_process";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import {
  compareVersions,
  contentDigest,
  isAllowedMarketplaceFile,
  jsonBytes,
  nextPatch,
  prepareMarketplaceBundle,
  validateVersion,
} from "./bundle.js";

export * from "./bundle.js";

export interface PublishOptions {
  archive?: string;
  pluginDir?: string;
  packCommand?: string;
  category?: string;
  allowPrerelease?: boolean;
  marketplaceDir?: string;
  repoUrl?: string;
  branch?: string;
  sourceRepo?: string;
  sourceCommit?: string;
  dryRun?: boolean;
  push?: boolean;
}

const catalogPath = ".agents/plugins/marketplace.json";
const claudeCatalogPath = ".claude-plugin/marketplace.json";
type Bundle = ReturnType<typeof prepareMarketplaceBundle>;

function regularPath(root: string, path: string) {
  let current = root;
  for (const part of path.split("/")) {
    current = join(current, part);
    const stat = lstatSync(current, { throwIfNoEntry: false });

    assert(!stat?.isSymbolicLink(), `Unexpected symlink: ${current}`);
  }
  return current;
}

function directoryFiles(root: string, all = false) {
  const files = new Map<string, Buffer>();
  function visit(prefix: string) {
    for (const entry of readdirSync(join(root, prefix), { withFileTypes: true })) {
      const path = prefix + entry.name;
      if (entry.isDirectory()) {
        if (
          all ||
          prefix ||
          /^(skills|assets|commands|rules|\.(codex|cursor|claude)-plugin)$/i.test(entry.name)
        )
          visit(path + "/");
      } else if (all || isAllowedMarketplaceFile(path)) {
        assert(entry.isFile(), `Expected regular file: ${path}`);

        files.set(path, readFileSync(join(root, path)));
      }
    }
  }
  if (lstatSync(root, { throwIfNoEntry: false })?.isDirectory()) visit("");
  return files;
}

export async function readPluginFiles(options: PublishOptions) {
  assert(!(options.archive && options.pluginDir), "Choose either archive or pluginDir");

  if (options.pluginDir) return directoryFiles(options.pluginDir);
  if (options.packCommand && !options.archive) return directoryFiles(".");

  assert(options.archive, "Specify --archive or --plugin-dir");

  const entries = await new Bun.Archive(await Bun.file(options.archive).bytes()).files();
  const files = new Map<string, Buffer>();
  for (const [raw, file] of entries) {
    const path = raw.replace(/^\.\//, "");
    if (!isAllowedMarketplaceFile(path)) continue;

    assert(!files.has(path), `Duplicate entry: ${path}`);

    files.set(path, Buffer.from(await file.bytes()));
  }
  return files;
}

function renderReadme(current: string, bundle: Bundle) {
  const title = "## Published Plugins";
  const bullet =
    `- \`${bundle.name}\` — ${bundle.displayName} (${bundle.shortDescription})`.replace(
      /[\r\n]+/g,
      " ",
    );
  const lines = current.split("\n");
  const start = lines.indexOf(title);
  if (start < 0) return current.trimEnd() + "\n\n" + title + "\n\n" + bullet + "\n";

  let i = start + 1;
  while (i < lines.length && !/^#{1,2} /.test(lines[i]!)) {
    if (lines[i]!.startsWith(`- \`${bundle.name}\` `)) {
      lines[i] = bullet;
      return lines.join("\n");
    }

    i++;
  }
  while (i > start + 1 && !lines[i - 1]?.trim()) i--;
  lines.splice(i, 0, bullet);
  return lines.join("\n");
}

type ReadFile = (path: string) => Buffer | undefined;
interface CatalogEntry {
  name: string;
  description?: string;
  version?: string;
  category?: string;
  source: string | { source?: string; path?: string };
}

/**
 * Claude Code reads its own catalog and looks for a plugin's servers in .mcp.json, so each entry
 * points it at the portable mcp.json, or repeats its servers with the scopes to ask for. Entries
 * that only this catalog has are kept while their plugin exists.
 */
function claudeCatalog(
  root: string,
  current: Record<string, unknown>,
  catalog: { name?: string; interface?: { displayName?: string }; plugins: CatalogEntry[] },
  read: ReadFile,
) {
  const label = catalog.interface?.displayName ?? catalog.name;
  const plugins = catalog.plugins.flatMap(({ name, description, version, category, source }) => {
    const path =
      typeof source === "string" ? source : source.source === "local" ? source.path : undefined;
    if (!path?.startsWith("./")) return [];

    const portable = read(path + "/mcp.json") && !read(path + "/.claude-plugin/plugin.json");
    return [
      {
        name,
        description,
        version,
        category: category?.toLowerCase(),
        source: path,
        ...(portable && { mcpServers: claudeServers(path, read) }),
      },
    ];
  });
  const shared = new Set(plugins.map(({ name }) => name));
  const own = ((current.plugins ?? []) as CatalogEntry[]).filter(
    ({ name, source }) =>
      !shared.has(name) && (typeof source !== "string" || existsSync(join(root, source))),
  );
  return {
    name: catalog.name,
    owner: { name: label },
    description: `${label} plugins`,
    ...current,
    plugins: [...plugins, ...own],
  };
}

interface Server {
  oauth?: { scopes: string };
  extensions?: Record<string, { auth?: { defaultScopes?: string[] } }>;
}

/** Without `oauth`, Claude Code asks only for the scope that a server's first refusal names. */
function claudeServers(path: string, read: ReadFile) {
  const manifest = JSON.parse(read(path + "/plugin.json")?.toString() ?? "{}");
  const lifted = manifest.extensions?.overseer?.mcpAuth;
  const { mcpServers } = JSON.parse(read(path + "/mcp.json")!.toString());
  let pinned = false;
  for (const [key, server] of Object.entries<Server>(mcpServers)) {
    // Plugins published before scopes moved to plugin.json still declare them here.
    const auth = lifted?.[key] ?? server.extensions?.["com.openai"]?.auth;
    delete server.extensions;
    if (!auth?.defaultScopes?.length) continue;

    server.oauth = { scopes: auth.defaultScopes.join(" ") };
    pinned = true;
  }
  return pinned ? mcpServers : "./mcp.json";
}

function plan(root: string, bundle: Bundle, opts: PublishOptions) {
  const { name, files, manifest } = bundle;
  const prefix = "plugins/" + name;
  const original = directoryFiles(regularPath(root, prefix), true);
  const catalogBytes = readFileSync(regularPath(root, catalogPath));
  const catalog = JSON.parse(catalogBytes.toString());

  assert(Array.isArray(catalog.plugins), "Expected catalog plugins array");

  const index = catalog.plugins.findIndex((plugin: { name: string }) => plugin.name === name);
  const existing = catalog.plugins[index];
  const diskVersion = original.has("plugin.json")
    ? JSON.parse(original.get("plugin.json")!.toString()).version
    : undefined;
  const previous = existing?.version ?? diskVersion;
  let version = bundle.version;
  const updates = new Map<string, Buffer | null>();
  const paths = [prefix, catalogPath, "README.md"];
  const readme = readFileSync(regularPath(root, "README.md"));
  const nextCategory = opts.category ?? bundle.category ?? existing?.category ?? "Productivity";
  const changes: string[] = [];
  function update(path: string, before: Buffer | undefined, after: Buffer | null) {
    if (after && before?.equals(after)) return;

    updates.set(path, after);
    changes.push(`${after ? (before ? "M" : "A") : "D"} ${path}`);
  }
  function updateClaude() {
    if (!catalog.name) return;

    paths.push(claudeCatalogPath);
    const claudeFile = regularPath(root, claudeCatalogPath);
    const claudeBytes = existsSync(claudeFile) ? readFileSync(claudeFile) : undefined;
    const read = (path: string) => {
      if (path.startsWith(`./${prefix}/`)) return files.get(path.slice(prefix.length + 3));

      const file = join(root, path);
      return existsSync(file) ? readFileSync(file) : undefined;
    };
    const current = claudeBytes ? JSON.parse(claudeBytes.toString()) : {};
    update(claudeCatalogPath, claudeBytes, jsonBytes(claudeCatalog(root, current, catalog, read)));
  }
  if (existing && previous !== undefined) {
    validateVersion(previous, true);
    const catalogDigest = existing.provenance?.contentDigest;
    const diskDigest = original.size > 0 ? contentDigest(original) : undefined;
    if (compareVersions(version, previous) <= 0) {
      const catalogMatches = catalogDigest === bundle.contentDigest;
      const legacyConsistent =
        !catalogDigest && diskDigest === bundle.contentDigest && diskVersion === previous;
      const categoryMatches = existing.category === nextCategory;
      if (
        (catalogMatches || legacyConsistent) &&
        diskDigest === bundle.contentDigest &&
        diskVersion === previous &&
        categoryMatches
      ) {
        updateClaude();
        return { version: previous, updates, paths, changes };
      }

      if (catalogMatches || legacyConsistent) {
        version = previous;
      } else {
        version = nextPatch(previous, opts.allowPrerelease === true);
      }
    }
  }
  const entry = {
    ...existing,
    name,
    description: bundle.description,
    version,
    source: { ...existing?.source, source: "local", path: "./" + prefix },
    policy: existing?.policy ?? { installation: "AVAILABLE", authentication: "ON_INSTALL" },
    category: nextCategory,
    provenance: {
      contentDigest: bundle.contentDigest,
      sourceRepo: opts.sourceRepo,
      sourceCommit: opts.sourceCommit,
    },
  };
  catalog.plugins[index < 0 ? catalog.plugins.length : index] = entry;
  for (const path of original.keys()) {
    if (!files.has(path)) update(prefix + "/" + path, original.get(path), null);
  }
  for (const [path, data] of files) {
    update(
      prefix + "/" + path,
      original.get(path),
      path === "plugin.json" ? jsonBytes({ ...manifest, version }) : data,
    );
  }
  // Write the digest last so a retry cannot mistake a partial install for a completed one.
  update("README.md", readme, Buffer.from(renderReadme(readme.toString(), bundle)));
  updateClaude();
  update(catalogPath, catalogBytes, jsonBytes(catalog));
  return { version, updates, paths, changes };
}

function git(cwd: string, ...args: string[]) {
  return execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
}

function commitAndPush(
  root: string,
  paths: string[],
  message: string,
  branch: string,
  push: boolean,
  temporary: boolean,
) {
  const dirty = git(root, "status", "--porcelain", "-uall", "--", ...paths);
  if (dirty) {
    git(root, "add", "-A", "--", ...paths);
    git(
      root,
      "-c",
      "user.name=" + (process.env.GIT_AUTHOR_NAME || "github-actions[bot]"),
      "-c",
      "user.email=" +
        (process.env.GIT_AUTHOR_EMAIL || "41898282+github-actions[bot]@users.noreply.github.com"),
      "-c",
      "commit.gpgsign=false",
      "commit",
      "--only",
      "-m",
      message,
      "--",
      ...paths,
    );
  }
  if (push && (dirty || !temporary)) {
    const result = spawnSync("git", ["push", "origin", "HEAD:" + branch], {
      cwd: root,
      encoding: "utf8",
    });
    if (result.error) throw result.error;
    if (result.status !== 0) return result.stderr || result.stdout || "Push failed";
  }
  return undefined;
}

function assertSafeExplicitPush(root: string, branch: string, pluginPrefix: string) {
  const remoteRef = git(root, "ls-remote", "--heads", "--", "origin", "refs/heads/" + branch);
  if (!remoteRef) return;

  git(root, "fetch", "--no-tags", "--", "origin", branch);
  const behind = git(root, "rev-list", "--count", "HEAD..FETCH_HEAD");

  assert.equal(
    behind,
    "0",
    `Refusing to push stale --marketplace-dir (behind origin/${branch} by ${behind} commits)`,
  );

  const aheadRaw = git(root, "rev-list", "FETCH_HEAD..HEAD");
  if (!aheadRaw) return;

  const isAllowedPath = (file: string) =>
    file === catalogPath ||
    file === claudeCatalogPath ||
    file === "README.md" ||
    file.startsWith(pluginPrefix + "/");
  const cumulative = git(
    root,
    "-c",
    "core.quotepath=false",
    "diff",
    "--name-only",
    "-z",
    "FETCH_HEAD..HEAD",
  )
    .split("\0")
    .filter(Boolean);

  assert(
    cumulative.every(isAllowedPath),
    "Refusing to push --marketplace-dir with unrelated unpushed commits",
  );

  for (const commit of aheadRaw.split("\n").filter(Boolean)) {
    const changed = git(
      root,
      "-c",
      "core.quotepath=false",
      "diff-tree",
      "-m",
      "--no-commit-id",
      "--name-only",
      "-r",
      "--root",
      "-z",
      commit,
    )
      .split("\0")
      .filter(Boolean);
    const allowed = changed.length > 0 && changed.every(isAllowedPath);

    assert(
      allowed,
      `Refusing to push --marketplace-dir with unrelated unpushed commit ${commit.slice(0, 12)}`,
    );
  }
}

export async function publishMarketplace(options: PublishOptions) {
  if (options.packCommand && !options.dryRun) execSync(options.packCommand, { stdio: "inherit" });
  const bundle = prepareMarketplaceBundle(
    await readPluginFiles(options),
    options.allowPrerelease === true,
  );
  const branch = options.branch ?? "main";
  git(process.cwd(), "check-ref-format", "--branch", branch);
  const sourceRepo = options.sourceRepo ?? process.env.GITHUB_REPOSITORY;
  const sourceCommit =
    options.sourceCommit ??
    process.env.GITHUB_SHA ??
    (spawnSync("git", ["rev-parse", "HEAD"], { encoding: "utf8" }).stdout?.trim() || undefined);
  const temp = options.marketplaceDir ? undefined : mkdtempSync(join(tmpdir(), "marketplace-"));
  const root = temp ? join(temp, "repo") : resolve(options.marketplaceDir!);
  try {
    if (temp)
      git(
        temp,
        "clone",
        "--depth",
        "1",
        "--branch",
        branch,
        "--",
        options.repoUrl ?? "ssh://git@github.com/becksclair/heliasar-marketplace.git",
        root,
      );
    if (!options.dryRun)
      assert.equal(
        git(root, "rev-parse", "--show-prefix"),
        "",
        "Expected marketplace repository root",
      );
    if (!temp && options.push && !options.dryRun)
      assertSafeExplicitPush(root, branch, "plugins/" + bundle.name);
    for (let attempt = 1; ; attempt++) {
      const { paths, changes, updates, version } = plan(root, bundle, {
        ...options,
        sourceRepo,
        sourceCommit,
      });
      const result = { name: bundle.name, version, contentDigest: bundle.contentDigest, changes };
      console.log(
        [options.dryRun ? "[dry-run]" : "", bundle.name + "@" + version, bundle.contentDigest]
          .join(" ")
          .trim(),
        changes.length ? "\n" + changes.join("\n") : "No marketplace changes",
      );
      if (options.dryRun) return result;

      for (const [path, data] of updates) {
        const target = join(root, path);
        if (data === null) rmSync(target);
        else {
          mkdirSync(dirname(target), { recursive: true });
          const staging = mkdtempSync(join(dirname(target), ".publish-"));
          try {
            const file = join(staging, "next");
            writeFileSync(file, data);
            renameSync(file, target);
          } finally {
            rmSync(staging, { recursive: true, force: true });
          }
        }
      }
      const error = commitAndPush(
        root,
        paths,
        `Publish ${bundle.name}@${version}`,
        branch,
        Boolean(temp || options.push),
        Boolean(temp),
      );
      if (!error) return result;
      if (
        !temp ||
        attempt >= 3 ||
        !/non-fast-forward|fetch first|cannot lock ref|\[rejected\]/i.test(error)
      )
        throw new Error(error);

      git(root, "fetch", "--depth", "1", "origin", branch);
      git(root, "reset", "--hard", "FETCH_HEAD");
    }
  } finally {
    if (temp) rmSync(temp, { recursive: true, force: true });
  }
}
