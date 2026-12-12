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

test("the package root re-exports each public subpath's values and types", async () => {
  const entries = Object.entries(manifest.exports).filter(([path]) => path !== "./oxlint-spacing");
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
