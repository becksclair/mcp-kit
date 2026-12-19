import { expect, test } from "bun:test";
import { z } from "zod";
import { validateSkillContracts } from "@heliasar/mcp-kit/plugin";
import type { SkillValidationOptions } from "@heliasar/mcp-kit/plugin";

const tools = [
  {
    name: "list_items",
    requiredScopes: ["read"],
    outputFields: ["items.count"],
    inputSchema: {
      type: "object",
      properties: {
        count: { type: "integer" },
        mode: { type: "string", enum: ["compact", "full"] },
        format: { const: "v1" },
      },
      required: ["count"],
      additionalProperties: false,
    },
  },
  {
    name: "delete_item",
    destructive: true,
    requiredScopes: ["write"],
    inputSchema: z.object({ id: z.string() }),
  },
  { name: "send", requiresConfirmation: true },
];
function check(text: string, overrides: Partial<SkillValidationOptions> = {}) {
  validateSkillContracts({
    skills: { example: text },
    tools,
    oauth: { baseScopes: ["read"], defaultScopes: ["read", "write"] },
    ...overrides,
  });
}
const block = (body: string) => "\n```json\n" + body + "\n```";
test("checks inline, fenced and enveloped references without Markdown false positives", () => {
  check("Use `list_items` with `count` and `some_flag` for structuredContent.items.count", {
    allowedIdentifierTokens: ["some_flag"],
  });
  check("### Example response" + block('{"items":[]}'));
  check("```ts\nDone\nconst x = helper({ a: 1 });\n```");
  check('Serialize with `JSON.stringify({ "ok": true })` or JSON.stringify({ "ok": true }).');
  check("Plain prose mentioning send without invoking the tool does not require confirmation.");
  for (const text of [
    "`bogus_tool`",
    "`missing_tool()`",
    "`missing_tool(id)`",
    "\n```text\ncall missing_tool\n```",
    block('{"tool":"not_real","arguments":{}}'),
    "missing({})",
  ])
    expect(() => check(text)).toThrow(/unknown tool/);

  expect(() => check("`list_items` structuredContent.items.wrong")).toThrow(/output field/);
});
test("checks strict example arguments with JSON Schema (including enum/const) and Zod", () => {
  for (const name of ["# list_items", "<!-- list_items -->", "Use `list_items`:", "list_items"]) {
    check(name + block('{"count":2,"mode":"compact","format":"v1"}'));

    expect(() => check(name + block("{}"))).toThrow(/missing count/);
  }

  expect(() => check('list_items({"count":1.5})')).toThrow(/integer/);
  expect(() => check('list_items({"count":1,"mode":"invalid"})')).toThrow(/enum/);
  expect(() => check('list_items({"count":1,"format":"v2"})')).toThrow(/constant/);
  expect(() => check(block('{"tool":"list_items","arguments":{"count":2,"extra":true}}'))).toThrow(
    /unexpected property/,
  );
  expect(() => check('Confirm delete_item({"id":42})')).toThrow(/invalid arguments/);

  check('Preview before executing delete_item({"id":"x"})');
});
test("requires scopes, safety guidance and private-data hygiene", () => {
  expect(() => check("ok", { oauth: { defaultScopes: ["read"] } })).toThrow(/default scope/);
  expect(() =>
    check("ok", { oauth: { defaultScopes: ["read", "write"], baseScopes: [] } }),
  ).toThrow(/base scope/);

  for (const name of ["send", "delete_item"]) {
    expect(() => check("`" + name + "`")).toThrow(/confirmation/);
    expect(() => check("Ask the reader to confirm your email, then call `" + name + "`.")).toThrow(
      /confirmation/,
    );
  }
  check("Always ask for explicit user confirmation before calling `send`.");
  for (const secret of [
    "vesper",
    "test.heliasar.com",
    "localhost",
    "127.0.0.1",
    "Bearer secret",
    "/Volumes/data",
    "/srv/test",
    "/home/user",
  ])
    expect(() => check(secret)).toThrow(/private data/);

  expect(() => check("restricted", { forbiddenPatterns: [/restricted/g] })).toThrow(/private data/);
});
