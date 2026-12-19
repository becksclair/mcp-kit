#!/usr/bin/env bun
import assert from "node:assert/strict";
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { publishMarketplace } from "../src/marketplace/index.ts";

const strings = [
  "config",
  "archive",
  "plugin-dir",
  "pack-command",
  "category",
  "repo-url",
  "branch",
  "marketplace-dir",
  "source-repo",
  "source-commit",
];
const flags = ["dry-run", "allow-prerelease", "push", "pack-only", "skip-pack"];
const { values } = parseArgs({
  options: Object.fromEntries(
    [...strings, ...flags].map((key) => [
      key,
      { type: flags.includes(key) ? "boolean" : "string" },
    ]),
  ),
});
const config = values.config ? JSON.parse(readFileSync(values.config, "utf8")) : {};
for (const [key, value] of Object.entries(config)) {
  assert(
    [
      "packCommand",
      "archive",
      "pluginDir",
      "category",
      "allowPrerelease",
      "repoUrl",
      "branch",
    ].includes(key),
    `Unexpected config key: ${key}`,
  );
  assert.equal(typeof value, key === "allowPrerelease" ? "boolean" : "string", key);
}
if (values.archive) delete config.pluginDir;
if (values["plugin-dir"]) delete config.archive;
for (const [key, value] of Object.entries(values)) {
  config[key.replace(/-(\w)/g, (_, c) => c.toUpperCase())] = value;
}
if (config.packOnly) {
  assert(!config.dryRun && !config.skipPack, "Invalid pack-only options");

  if (config.packCommand) execSync(config.packCommand, { stdio: "inherit" });
} else {
  if (config.skipPack) {
    if (config.packCommand && !config.archive && !config.pluginDir) config.pluginDir = ".";
    delete config.packCommand;
  }
  await publishMarketplace(config);
}
