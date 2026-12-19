import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import ts from "typescript";

const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));

test("the toolkit uses built-in SQLite without a native driver or ORM", () => {
  const forbidden =
    /^(?:better-sqlite3|sqlite3|sqlite|typeorm|sequelize|@sequelize\/core|drizzle-orm|@prisma\/client|@mikro-orm\/.*|objection)$/;

  for (const section of [
    "dependencies",
    "devDependencies",
    "optionalDependencies",
    "peerDependencies",
  ]) {
    for (const [name, spec] of Object.entries(manifest[section] ?? {})) {
      const alias = /^npm:((?:@[^/]+\/)?[^@]+)/.exec(spec)?.[1];

      assert.doesNotMatch(alias ?? name, forbidden);
    }
  }
});

// Dev-only source entries stay outside `dist/` and the root export so production imports never
// load Bun-only development tooling or its optional peers.
const SOURCE_DEV_ENTRIES = ["./dev-host", "./dev-jwks", "./marketplace", "./plugin"];
const NOT_MIRRORED = new Set([
  "./oxlint-spacing",
  "./conformance",
  "./smoke",
  ...SOURCE_DEV_ENTRIES,
]);

test("only dev tooling entries are shipped as source, outside the root and production dependencies", () => {
  const sourceEntries = Object.entries(manifest.exports)
    .filter(([, entry]) => typeof entry === "object" && !entry.import.startsWith("./dist/"))
    .map(([path]) => path);

  assert.deepEqual(sourceEntries, SOURCE_DEV_ENTRIES);
  assert.deepEqual(manifest.exports["./dev-host"], {
    types: "./src/dev-host/index.ts",
    import: "./src/dev-host/index.ts",
  });
  assert.deepEqual(manifest.exports["./dev-jwks"], {
    types: "./src/dev-host/keys.d.mts",
    import: "./src/dev-host/keys.mjs",
  });
  assert.deepEqual(manifest.exports["./plugin"], {
    types: "./src/plugin/index.ts",
    import: "./src/plugin/index.ts",
  });
  assert.ok(manifest.files.includes("src/dev-host"));
  assert.ok(manifest.files.includes("src/plugin"));

  for (const peer of ["@modelcontextprotocol/ext-apps", "@modelcontextprotocol/client"]) {
    assert.equal(manifest.dependencies[peer], undefined, `${peer} must stay out of dependencies`);
    assert.equal(
      manifest.peerDependenciesMeta[peer]?.optional,
      true,
      `${peer} must be an optional peer`,
    );
  }

  for (const [path, entry] of Object.entries(manifest.exports)) {
    if (NOT_MIRRORED.has(path)) continue;

    assert.match(entry.import, /^\.\/dist\//, `${path} must still ship from dist`);
  }
});

test("standalone tooling is packaged without polluting the root", async () => {
  const root = await import(manifest.name);
  for (const [path, fn] of [
    ["smoke", "runConnectorSmoke"],
    ["conformance", "assertToolContracts"],
  ]) {
    const entry = manifest.exports["./" + path];

    assert.ok(readFileSync(entry.types, "utf8").includes(fn));
    assert.equal(typeof (await import(manifest.name + "/" + path))[fn], "function");
    assert.equal(root[fn], undefined);
  }

  assert.equal(manifest.exports["./marketplace"].import, "./src/marketplace/index.ts");

  for (const dir of ["bin", "src/marketplace", "src/smoke", "src/conformance"])
    assert.ok(manifest.files.includes(dir));

  assert.equal(manifest.exports["./smoke"].bun, "./src/smoke/index.ts");
  assert.equal(manifest.exports["./conformance"].bun, "./src/conformance/index.ts");

  for (const name of ["smoke-connector", "publish-marketplace"]) {
    assert.equal(manifest.bin[name], "bin/" + name + ".mjs");
    assert.match(readFileSync(manifest.bin[name], "utf8"), /^#!\/usr\/bin\/env (node|bun)/);
  }
});

test("built production modules never import the dev host or its peers", async () => {
  const { readdir } = await import("node:fs/promises");
  const files = await readdir(new URL("../dist/", import.meta.url), { recursive: true });
  for (const file of files.filter((name) => name.endsWith(".js"))) {
    const source = readFileSync(new URL(`../dist/${file}`, import.meta.url), "utf8");

    assert.doesNotMatch(
      source,
      /dev-host|src\/plugin|ext-apps|@modelcontextprotocol\/client/,
      file,
    );
  }
});

test("the package root re-exports each public subpath's values and types", async () => {
  const entries = Object.entries(manifest.exports).filter(([path]) => !NOT_MIRRORED.has(path));
  for (const [path, entry] of entries) {
    assert.ok(entry.types, `Missing types export for ${path}`);
  }

  const program = ts.createProgram(
    entries.map(([, entry]) => entry.types),
    {
      module: ts.ModuleKind.NodeNext,
      types: [],
    },
  );
  const checker = program.getTypeChecker();

  function exportsOf(path) {
    const source = program.getSourceFile(path);

    assert.ok(source, `Missing declarations at ${path}`);

    return checker.getExportsOfModule(checker.getSymbolAtLocation(source));
  }

  const root = await import(manifest.name);
  const resolve = (symbol) =>
    symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
  const symbols = new Map(
    exportsOf(manifest.exports["."].types).map((symbol) => [symbol.name, resolve(symbol)]),
  );

  for (const [subpath, entry] of entries) {
    if (subpath === ".") continue;

    const api = await import(manifest.name + subpath.slice(1));
    for (const [name, value] of Object.entries(api)) {
      assert.equal(root[name], value, `${subpath} runtime export ${name}`);
    }

    for (const symbol of exportsOf(entry.types)) {
      assert.ok(
        symbols.get(symbol.name) === resolve(symbol),
        `${subpath} declaration ${symbol.name}`,
      );
    }
  }
});
