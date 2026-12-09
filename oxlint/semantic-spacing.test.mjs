import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";

const REPO_ROOT = resolve(import.meta.dirname, "..");
const OXLINT_BIN = join(REPO_ROOT, "node_modules", ".bin", "oxlint");
const PLUGIN_PATH = join(REPO_ROOT, "oxlint", "semantic-spacing.mjs");

function lintFixture(filename, source, { fix = false } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "mcp-kit-spacing-"));

  try {
    const configPath = join(dir, ".oxlintrc.json");
    const filePath = join(dir, filename);
    writeFileSync(
      configPath,
      JSON.stringify({
        jsPlugins: [PLUGIN_PATH],
        rules: {
          "spacing/guard-gap": "error",
          "spacing/assertion-gap": "error",
          "spacing/jsx-region-spacing": "error",
        },
      }),
    );
    writeFileSync(filePath, source);

    const args = ["-c", configPath, ...(fix ? ["--fix"] : []), filePath];
    let ok = true;
    let output = "";
    try {
      output = execFileSync(OXLINT_BIN, args, { encoding: "utf8", stdio: "pipe" });
    } catch (error) {
      ok = false;
      output = `${error.stdout ?? ""}${error.stderr ?? ""}`;
    }

    return { ok, output, content: readFileSync(filePath, "utf8") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("oxlint/semantic-spacing plugin", () => {
  it("reports and autofixes missing blank lines after guard clauses while keeping grouped guards together", () => {
    const input = [
      "export function parse(a: string | null, b: string | null) {",
      "  if (!a) return null;",
      "  if (!b) return null;",
      "  const joined = `${a}:${b}`;",
      "  return joined;",
      "}",
      "",
    ].join("\n");

    const check = lintFixture("sample.ts", input);

    assert.equal(check.ok, false);
    assert.match(check.output, /guard-gap/);

    const fixed = lintFixture("sample.ts", input, { fix: true });

    assert.equal(fixed.ok, true);
    assert.equal(
      fixed.content,
      [
        "export function parse(a: string | null, b: string | null) {",
        "  if (!a) return null;",
        "  if (!b) return null;",
        "",
        "  const joined = `${a}:${b}`;",
        "  return joined;",
        "}",
        "",
      ].join("\n"),
    );
  });

  it("reports and autofixes missing blank lines around node:assert and expect assertions", () => {
    const input = [
      'import assert from "node:assert/strict";',
      "export function testCase() {",
      "  const value = 2 + 2;",
      "  assert.equal(value, 4);",
      "  assert.notEqual(value, 5);",
      "  const next = value + 1;",
      "  assert.equal(next, 5);",
      "}",
      "",
    ].join("\n");

    const check = lintFixture("sample.test.ts", input);

    assert.equal(check.ok, false);
    assert.match(check.output, /assertion-gap/);

    const fixed = lintFixture("sample.test.ts", input, { fix: true });

    assert.equal(fixed.ok, true);
    assert.equal(
      fixed.content,
      [
        'import assert from "node:assert/strict";',
        "export function testCase() {",
        "  const value = 2 + 2;",
        "",
        "  assert.equal(value, 4);",
        "  assert.notEqual(value, 5);",
        "",
        "  const next = value + 1;",
        "",
        "  assert.equal(next, 5);",
        "}",
        "",
      ].join("\n"),
    );
  });

  it("reports and autofixes missing blank lines at JSX region boundaries without touching inline labels", () => {
    const input = [
      "export function View() {",
      "  return (",
      "    <main>",
      "      <header><h1>Title</h1></header>",
      "      <form><label>Key</label><input /></form>",
      '      <div role="status">Saved</div>',
      "    </main>",
      "  );",
      "}",
      "",
    ].join("\n");

    const check = lintFixture("view.tsx", input);

    assert.equal(check.ok, false);
    assert.match(check.output, /jsx-region-spacing/);

    const fixed = lintFixture("view.tsx", input, { fix: true });

    assert.equal(fixed.ok, true);
    assert.equal(
      fixed.content,
      [
        "export function View() {",
        "  return (",
        "    <main>",
        "      <header><h1>Title</h1></header>",
        "",
        "      <form><label>Key</label><input /></form>",
        "",
        '      <div role="status">Saved</div>',
        "    </main>",
        "  );",
        "}",
        "",
      ].join("\n"),
    );
  });
});
