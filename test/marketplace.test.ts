import { afterEach, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertMarketplaceArchiveCompatibility,
  assertMarketplaceSkillUpgrade,
} from "../src/conformance/index.ts";
import {
  compareVersions,
  contentDigest,
  isAllowedMarketplaceFile,
  prepareMarketplaceBundle,
  publishMarketplace,
  readPluginFiles,
  validateVersion,
} from "@heliasar/mcp-kit/marketplace";

const roots: string[] = [];
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});
const catalog = ".agents/plugins/marketplace.json";
const skill = "skills/example/SKILL.md";
const auth = { type: "oauth", baseScopes: ["read"], defaultScopes: ["read", "write"] };
const manifest = {
  name: "example",
  description: "Example",
  version: "1.2.3",
  extensions: {
    overseer: { sessionScope: "user" },
    "com.openai": {
      interface: {
        displayName: "Example App",
        shortDescription: "Read things",
        logo: "./assets/icon.png",
        composerIcon: "./assets/icon.png",
      },
    },
  },
};
const config = {
  mcpServers: {
    one: {
      type: "streamable-http",
      url: "https://example.org/mcp",
      extensions: { "com.openai": { auth } },
    },
    two: {
      url: "https://example.org/other",
      headers: { Hello: "World" },
      extensions: { other: {} },
    },
  },
};
function put(root: string, path: string, data: unknown) {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), typeof data === "string" ? data : JSON.stringify(data));
}
function local(name: string) {
  return { name, category: "Coding", source: { source: "local", path: "./plugins/" + name } };
}
function git(cwd: string, ...args: string[]) {
  return execFileSync(
    "git",
    [
      "-c",
      "user.name=test",
      "-c",
      "user.email=test@example.org",
      "-c",
      "commit.gpgSign=false",
      ...args,
    ],
    { cwd, encoding: "utf8" },
  ).trim();
}
function fixture() {
  const root = mkdtempSync(join(tmpdir(), "market-test-"));
  roots.push(root);
  const marketplaceDir = join(root, "market");
  const pluginDir = join(root, "stage");
  const destination = join(marketplaceDir, "plugins/example");
  put(pluginDir, "plugin.json", manifest);
  put(pluginDir, "mcp.json", config);
  put(pluginDir, "assets/icon.png", "image");
  put(pluginDir, skill, "v1");
  put(pluginDir, "secret.env", "never");
  put(marketplaceDir, catalog, { plugins: [] });
  put(marketplaceDir, "README.md", "# Index\n\n## Published Plugins\n\n## Other\n");
  git(marketplaceDir, "init", "-qb", "main");
  git(marketplaceDir, "add", ".");
  git(marketplaceDir, "commit", "-qm", "initial");
  const options = { marketplaceDir, pluginDir, sourceRepo: "owner/project", sourceCommit: "abc" };
  const entry = () => JSON.parse(readFileSync(join(marketplaceDir, catalog), "utf8")).plugins[0];
  async function snapshot() {
    const result = await publishMarketplace(options);
    return { ...result, files: await readPluginFiles({ pluginDir: destination }) };
  }
  return { root, options, entry, snapshot, destination, marketplaceDir, pluginDir };
}

test("Codex transport, auth lifting, allowed paths and icon checks", async () => {
  const { pluginDir } = fixture();
  const files = await readPluginFiles({ pluginDir });

  expect(files.has("secret.env")).toBe(false);

  for (const path of [
    "commands/a/b.md",
    "rules/sub/a.markdown",
    ".codex-plugin/plugin.json",
    ".cursor-plugin/plugin.json",
    ".claude-plugin/plugin.json",
    "skills/a/references/data.json",
    "assets/x.jpeg",
  ])
    expect(isAllowedMarketplaceFile(path)).toBe(true);
  for (const path of [
    "/plugin.json",
    "../mcp.json",
    "assets/.x.png",
    "assets/foo/bar.png",
    "commands/../foo.md",
    "skills/Bad/SKILL.md",
    "rules/test.txt",
    "assets/a\\b.jpg",
    "assets/x\0.png",
  ])
    expect(isAllowedMarketplaceFile(path)).toBe(false);
  files.set(".mcp.json", files.get("mcp.json")!);
  files.delete("mcp.json");
  const bundle = prepareMarketplaceBundle(files);
  assertMarketplaceArchiveCompatibility(files, bundle.files);

  expect(bundle.manifest.extensions.overseer).toEqual({
    sessionScope: "user",
    mcpAuth: { one: auth },
  });
  expect(contentDigest(new Map([...bundle.files].toReversed()))).toBe(bundle.contentDigest);
  expect(() => assertMarketplaceArchiveCompatibility(files, files)).toThrow();

  files.set(
    ".mcp.json",
    Buffer.from(
      JSON.stringify({ mcpServers: { x: { url: "https://example.org", unexpected: true } } }),
    ),
  );

  expect(() => prepareMarketplaceBundle(files)).toThrow(/Codex/);

  files.delete("assets/icon.png");

  expect(() => prepareMarketplaceBundle(files)).toThrow(/icon/);
});

test("skill delivery, catalog provenance, no churn, manual bump and legacy disk fallback", async () => {
  const { snapshot, entry, pluginDir, marketplaceDir, options } = fixture();
  const before = await snapshot();

  expect(entry().provenance).toEqual({
    contentDigest: before.contentDigest,
    sourceRepo: "owner/project",
    sourceCommit: "abc",
  });
  expect(readFileSync(join(marketplaceDir, "README.md"), "utf8")).toContain(
    "- `example` — Example App (Read things)\n\n## Other",
  );

  put(pluginDir, skill, "v2");
  const after = await snapshot();
  const head = git(marketplaceDir, "rev-parse", "HEAD");
  const repeat = await snapshot();
  assertMarketplaceSkillUpgrade(before, after, repeat, skill, "v2");

  expect(entry().version).toBe("1.2.4");
  expect(git(marketplaceDir, "rev-parse", "HEAD")).toBe(head);

  const custom = {
    ...entry(),
    policy: { installation: "HIDDEN" },
    keywords: ["custom"],
    interface: { theme: "blue" },
  };
  delete custom.provenance;
  put(marketplaceDir, catalog, { plugins: [custom] });
  git(marketplaceDir, "commit", "-qam", "legacy");

  expect((await publishMarketplace(options)).changes).toEqual([]);

  put(pluginDir, "plugin.json", { ...manifest, version: "1.10.0" });

  expect((await snapshot()).contentDigest).toBe(after.contentDigest);
  expect(entry()).toMatchObject({ ...custom, version: "1.10.0" });
});

test("a named marketplace also gets a Claude Code catalog that finds portable servers", async () => {
  const { marketplaceDir, options } = fixture();
  const claude = ".claude-plugin/marketplace.json";
  const read = () => JSON.parse(readFileSync(join(marketplaceDir, claude), "utf8"));
  const scoped = {
    type: "streamable-http",
    url: "https://example.org/mcp",
    oauth: { scopes: "read write" },
  };
  const remote = { name: "remote", source: { source: "git-subdir", url: "x", path: "./sub" } };
  put(marketplaceDir, catalog, {
    name: "Market",
    interface: { displayName: "My Market" },
    plugins: [local("native"), local("skills-only"), local("unscoped"), local("older"), remote],
  });
  put(marketplaceDir, "plugins/native/.claude-plugin/plugin.json", { name: "native" });
  put(marketplaceDir, "plugins/native/mcp.json", config);
  put(marketplaceDir, "plugins/unscoped/mcp.json", {
    mcpServers: {
      one: {
        url: "https://example.org",
        extensions: { "com.openai": { auth: { defaultScopes: [] } } },
      },
    },
  });
  // Published before scopes moved into plugin.json.
  put(marketplaceDir, "plugins/older/mcp.json", { mcpServers: { one: config.mcpServers.one } });
  put(marketplaceDir, claude, {
    owner: { name: "Kept" },
    plugins: [
      { name: "own", source: "./own" },
      { name: "remote", source: { source: "github", repo: "x/remote" } },
      { name: "removed", source: "./plugins/removed" },
    ],
  });
  put(marketplaceDir, "own/mcp.json", config);
  git(marketplaceDir, "add", ".");
  git(marketplaceDir, "commit", "-qm", "catalogs");

  const { changes } = await publishMarketplace(options);

  expect(changes).toContain("M " + claude);
  expect(git(marketplaceDir, "status", "--porcelain")).toBe("");
  expect(read()).toEqual({
    name: "Market",
    owner: { name: "Kept" },
    description: "My Market plugins",
    plugins: [
      { name: "native", category: "coding", source: "./plugins/native" },
      { name: "skills-only", category: "coding", source: "./plugins/skills-only" },
      {
        name: "unscoped",
        category: "coding",
        source: "./plugins/unscoped",
        mcpServers: "./mcp.json",
      },
      {
        name: "older",
        category: "coding",
        source: "./plugins/older",
        mcpServers: { one: scoped },
      },
      {
        name: "example",
        description: "Example",
        version: "1.2.3",
        category: "productivity",
        source: "./plugins/example",
        // Claude Code otherwise asks only for the scope the server's first refusal names.
        mcpServers: {
          one: scoped,
          two: { url: "https://example.org/other", headers: { Hello: "World" } },
        },
      },
      { name: "own", source: "./own" },
      { name: "remote", source: { source: "github", repo: "x/remote" } },
    ],
  });

  // Upgrading the publisher must reach plugins that have nothing new to publish.
  const saved = read();
  git(marketplaceDir, "rm", "-q", claude);
  git(marketplaceDir, "commit", "-qm", "no Claude catalog");
  const repaired = await publishMarketplace(options);

  expect(repaired).toMatchObject({ version: "1.2.3", changes: ["A " + claude] });
  expect(read().plugins).toEqual(saved.plugins.slice(0, 5));
  expect((await publishMarketplace(options)).changes).toEqual([]);

  // Without a name there is nothing to write, so an edit in progress stays uncommitted.
  put(marketplaceDir, catalog, { plugins: [] });
  git(marketplaceDir, "commit", "-qam", "unnamed");
  put(marketplaceDir, claude, { plugins: [] });
  await publishMarketplace(options);

  expect(git(marketplaceDir, "status", "--porcelain")).toContain(claude);
});

test("dry run skips commands and writes, scoped commits recover interrupted writes and pushes", async () => {
  const { root, options, marketplaceDir, pluginDir } = fixture();
  const remote = join(root, "remote.git");
  git(root, "clone", "--bare", "-q", marketplaceDir, remote);
  git(marketplaceDir, "remote", "add", "origin", remote);
  const result = await publishMarketplace({ ...options, dryRun: true, packCommand: "exit 42" });

  expect(result.changes).toContain("A plugins/example/plugin.json");
  expect(git(marketplaceDir, "status", "--porcelain")).toBe("");

  put(marketplaceDir, "other", "staged");
  git(marketplaceDir, "add", "other");
  await publishMarketplace(options);

  expect(git(marketplaceDir, "diff", "--cached", "--name-only")).toBe("other");

  git(marketplaceDir, "reset", "--mixed", "HEAD~1");
  await publishMarketplace(options);

  expect(git(marketplaceDir, "status", "--porcelain")).toBe("?? other");

  await publishMarketplace({ ...options, push: true });

  expect(git(remote, "rev-parse", "HEAD")).toBe(git(marketplaceDir, "rev-parse", "HEAD"));

  rmSync(join(pluginDir, skill));
  const plan = await publishMarketplace({ ...options, dryRun: true });

  expect(plan.changes).toContain("D plugins/example/" + skill);
  expect(existsSync(join(marketplaceDir, "plugins/example", skill))).toBe(true);
});

test("Bun CLI loads an archive via config, runs pack and publishes from a private temporary clone", async () => {
  const { root, marketplaceDir, pluginDir } = fixture();
  const remote = join(root, "remote.git");
  git(root, "clone", "--bare", "-q", marketplaceDir, remote);
  const files = await readPluginFiles({ pluginDir });
  files.set("hidden.txt", Buffer.from("secret"));
  await Bun.write(
    join(root, "example.tar.gz"),
    await new Bun.Archive(Object.fromEntries(files), { compress: "gzip" }).bytes(),
  );
  put(root, "config.json", {
    packCommand: "touch packed",
    archive: "example.tar.gz",
    category: "Custom",
    repoUrl: pathToFileURL(remote).href,
  });
  const output = execFileSync(
    process.execPath,
    [resolve("bin/publish-marketplace.mjs"), "--config", "config.json"],
    { cwd: root, encoding: "utf8" },
  );

  expect(output).toContain("sha256:");
  expect(existsSync(join(root, "packed"))).toBe(true);
  expect(JSON.parse(git(remote, "show", "HEAD:" + catalog)).plugins[0].category).toBe("Custom");
  expect(git(remote, "ls-tree", "-r", "HEAD")).not.toContain("hidden.txt");
});

test("versions reject invalid semver and prereleases by default; prerelease bump does not skip stable", async () => {
  for (const invalid of [
    "1.0",
    "1.0.x",
    "v1.2.3",
    "1.0.0+build",
    "01.02.03",
    "1.2.3-01",
    "1.2.3-.",
    "1.2.3-alpha..1",
    "1.2.3--",
    "1.2.3-local.3",
  ])
    expect(() => validateVersion(invalid)).toThrow();

  expect(compareVersions("1.0.0-local.10", "1.0.0-local.3")).toBeGreaterThan(0);

  const { options, pluginDir } = fixture();
  put(pluginDir, "plugin.json", { ...manifest, version: "1.2.3-local.3" });

  await expect(publishMarketplace(options)).rejects.toThrow(/Prerelease/);

  await publishMarketplace({ ...options, allowPrerelease: true });
  put(pluginDir, skill, "v2 prerelease edit");

  expect((await publishMarketplace({ ...options, allowPrerelease: true })).version).toBe(
    "1.2.3-local.4",
  );

  put(pluginDir, "plugin.json", manifest);

  expect((await publishMarketplace(options)).version).toBe("1.2.3");
});

test("preserves existing catalog category, repairs partial disk drift, and recovers crashed legacy writes", async () => {
  const { options, marketplaceDir, pluginDir, entry } = fixture();
  const minimalManifest = {
    ...manifest,
    extensions: {
      "com.openai": {
        interface: {
          displayName: "Example App",
          shortDescription: "Read things",
          logo: "./assets/icon.png",
          composerIcon: "./assets/icon.png",
        },
      },
    },
  };
  put(pluginDir, "plugin.json", minimalManifest);
  await publishMarketplace({ ...options, category: "Entertainment" });

  expect(entry().category).toBe("Entertainment");

  // Re-publishing with changed content and no category in manifest/opts preserves Entertainment.
  put(pluginDir, skill, "v2 category check");
  await publishMarketplace(options);

  expect(entry().category).toBe("Entertainment");
  expect(entry().version).toBe("1.2.4");

  // Partial disk drift under matching catalog digest must be repaired without bumping version.
  rmSync(join(marketplaceDir, "plugins/example", skill));
  const repaired = await publishMarketplace(options);

  expect(repaired.version).toBe("1.2.4");
  expect(repaired.changes).toContain("A plugins/example/" + skill);
  expect(existsSync(join(marketplaceDir, "plugins/example", skill))).toBe(true);

  // Crashed legacy write: plugins/example updated to v3 + 1.2.5 on disk while catalog stayed 1.2.4 without provenance.
  put(pluginDir, skill, "v3 crashed legacy");
  const legacyCatalog = { plugins: [{ ...entry(), version: "1.2.4" }] };
  delete legacyCatalog.plugins[0].provenance;
  put(marketplaceDir, catalog, legacyCatalog);
  git(marketplaceDir, "commit", "-qam", "simulate legacy catalog");
  put(marketplaceDir, "plugins/example/" + skill, "v3 crashed legacy");
  put(marketplaceDir, "plugins/example/plugin.json", {
    ...JSON.parse(readFileSync(join(marketplaceDir, "plugins/example/plugin.json"), "utf8")),
    version: "1.2.5",
  });
  const recovered = await publishMarketplace(options);

  expect(recovered.version).toBe("1.2.5");
  expect(entry().version).toBe("1.2.5");
  expect(entry().provenance?.contentDigest).toBe(recovered.contentDigest);

  // Explicit category update on an unchanged bundle updates the catalog without bumping version.
  const recategorized = await publishMarketplace({ ...options, category: "Communication" });

  expect(recategorized.version).toBe("1.2.5");
  expect(recategorized.changes).toEqual(["M " + catalog]);
  expect(entry().category).toBe("Communication");
  expect(entry().version).toBe("1.2.5");
});

test("retryable push rejection is retried only in a disposable clone", async () => {
  const { root, marketplaceDir, pluginDir, options } = fixture();
  const remote = join(root, "remote.git");
  git(root, "clone", "--bare", "-q", marketplaceDir, remote);
  git(marketplaceDir, "remote", "add", "origin", remote);
  const hook = "hooks/pre-receive";
  put(
    remote,
    hook,
    "#!/bin/sh\nif test ! -f attempted; then touch attempted; echo 'cannot lock ref' >&2; exit 1; fi\n",
  );
  chmodSync(join(remote, hook), 0o755);

  await expect(publishMarketplace({ ...options, push: true })).rejects.toThrow(/cannot lock ref/);
  expect(git(marketplaceDir, "log", "-1", "--format=%s")).toBe("Publish example@1.2.3");

  rmSync(join(remote, "attempted"));
  await publishMarketplace({ repoUrl: pathToFileURL(remote).href, pluginDir });

  expect(git(remote, "log", "-1", "--format=%s")).toBe("Publish example@1.2.3");
}, 15000);

test("rejects symlinks in bundle and marketplace destinations", async () => {
  const { options, marketplaceDir, pluginDir } = fixture();
  symlinkSync(pluginDir, join(marketplaceDir, "plugins"));

  await expect(publishMarketplace(options)).rejects.toThrow(/symlink/);

  symlinkSync(join(pluginDir, "secret.env"), join(pluginDir, "assets/link.png"));

  await expect(readPluginFiles(options)).rejects.toThrow(/regular file/);
});

test("explicit --marketplace-dir --push refuses unrelated unpushed commits and stale checkouts", async () => {
  const { root, marketplaceDir, options } = fixture();
  const remote = join(root, "remote.git");
  git(root, "clone", "--bare", "-q", marketplaceDir, remote);
  git(marketplaceDir, "remote", "add", "origin", remote);

  // Unrelated unpushed commit must be refused without mutating or pushing.
  put(marketplaceDir, "unrelated.txt", "do not push");
  git(marketplaceDir, "add", "unrelated.txt");
  git(marketplaceDir, "commit", "-qm", "unrelated local commit");

  await expect(publishMarketplace({ ...options, push: true })).rejects.toThrow(
    /unrelated unpushed commit/,
  );
  expect(git(remote, "ls-tree", "-r", "--name-only", "HEAD")).not.toContain("unrelated.txt");

  // Reset to origin/main, advance remote, and ensure stale checkout is refused before mutating.
  git(marketplaceDir, "reset", "--hard", "origin/main");
  const other = join(root, "other");
  git(root, "clone", "-q", remote, other);
  put(other, "remote-only.txt", "ahead on remote");
  git(other, "add", "remote-only.txt");
  git(other, "commit", "-qm", "advance remote");
  git(other, "push", "-q", "origin", "HEAD:main");

  await expect(publishMarketplace({ ...options, push: true })).rejects.toThrow(/stale/);
  expect(git(marketplaceDir, "status", "--porcelain")).toBe("");

  // Merge commit introducing an unrelated file must also be rejected.
  git(marketplaceDir, "pull", "--ff-only", "-q", "origin", "main");
  git(marketplaceDir, "checkout", "-qb", "side");
  put(marketplaceDir, "merged-unrelated.txt", "sneaky");
  git(marketplaceDir, "add", "merged-unrelated.txt");
  git(marketplaceDir, "commit", "-qm", "side commit");
  git(marketplaceDir, "checkout", "-q", "main");
  git(marketplaceDir, "merge", "--no-ff", "-qm", "merge side", "side");

  await expect(publishMarketplace({ ...options, push: true })).rejects.toThrow(/unrelated/);

  // Pushing to a brand-new remote branch works when the branch does not exist yet.
  git(marketplaceDir, "reset", "--hard", "origin/main");
  await publishMarketplace({ ...options, branch: "preview", push: true });

  expect(git(remote, "rev-parse", "refs/heads/preview")).toBe(
    git(marketplaceDir, "rev-parse", "HEAD"),
  );
});
