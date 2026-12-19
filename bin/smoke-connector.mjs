#!/usr/bin/env node
import assert from "node:assert/strict";
import { parseArgs } from "node:util";

const { runConnectorSmoke } = await import(
  typeof Bun !== "undefined" ? "../src/smoke/index.ts" : "../dist/smoke/index.js"
);

const { values } = parseArgs({
  options: {
    "base-url": { type: "string" },
    "mcp-path": { type: "string" },
    "private-paths": { type: "string" },
    "icon-paths": { type: "string" },
    "read-tool": { type: "string" },
    "read-args-json": { type: "string" },
    "widget-uri": { type: "string" },
    "bearer-token": { type: "string" },
    "check-auth-server": { type: "boolean" },
  },
});

assert(values["base-url"], "Specify --base-url");

const paths = (value) => value?.split(/[,\s]+/).filter(Boolean);
await runConnectorSmoke({
  baseUrl: values["base-url"],
  mcpPath: values["mcp-path"],
  privatePaths: paths(values["private-paths"]),
  iconPaths: paths(values["icon-paths"]),
  readTool: values["read-tool"],
  readArgs: JSON.parse(values["read-args-json"] ?? "{}"),
  widgetUri: values["widget-uri"],
  bearerToken: values["bearer-token"] ?? process.env.SMOKE_BEARER_TOKEN,
  checkAuthServer: values["check-auth-server"],
});
console.log("Connector smoke passed");
