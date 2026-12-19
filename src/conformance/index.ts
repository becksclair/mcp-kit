import assert from "node:assert/strict";
import {
  assertTransport,
  contentDigest,
  isAllowedMarketplaceFile,
  nextPatch,
  validateVersion,
} from "../marketplace/bundle.js";
import type { BundleFiles } from "../marketplace/bundle.js";
import { assertListBudget, checkDiscovery } from "../smoke/index.js";

export async function assertOAuthDiscoveryAndAuth(options: {
  endpoint: string;
  readOnlyToken: string;
  readWriteToken: string;
  /** Exercise a disposable fixture, never a production mutation. */
  probe: (token: string, operation: "read" | "write") => Promise<Response>;
}) {
  await checkDiscovery(new URL(options.endpoint), true);
  const { probe, readOnlyToken, readWriteToken } = options;

  assert(readOnlyToken && readWriteToken && readOnlyToken !== readWriteToken);

  for (const [token, op, expectedStatus] of [
    [readOnlyToken, "read", undefined],
    [readOnlyToken, "write", 403],
    [readWriteToken, "read", undefined],
    [readWriteToken, "write", undefined],
  ] as const) {
    const response = await probe(token, op);
    try {
      if (expectedStatus !== undefined) assert.equal(response.status, expectedStatus);
      else assert(response.ok);
    } finally {
      await response.body?.cancel().catch(() => undefined);
    }
  }
}

const CREDENTIAL_KEY_PATTERN =
  /^_meta$|^token$|^(?:.*[_-])?(?:access_?token|refresh_?token|id_?token|session_?token|auth_?token|bearer_?token|oauth_?token|api_?key|client_?secret|private_?key|secret_?key|secret|password|passwd|authorization|set-cookie|cookie)$/i;
const CREDENTIAL_VALUE_PATTERN =
  /\b(?:Bearer|Basic)\s+\S+|-----BEGIN [^\n]*PRIVATE KEY-----|\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}|\bsk-[A-Za-z0-9_-]{20,}|\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/i;

function assertNoCredentialLeak(
  value: unknown,
  path: string,
  forbiddenValues?: readonly string[],
): void {
  if (typeof value === "string") {
    assert.doesNotMatch(value, CREDENTIAL_VALUE_PATTERN, `Credential value leaked at ${path}`);

    for (const secret of forbiddenValues ?? []) {
      assert(!secret || !value.includes(secret), `Forbidden secret leaked at ${path}`);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoCredentialLeak(value[i], `${path}[${i}]`, forbiddenValues);
    }
    return;
  }
  if (!value || typeof value !== "object") return;

  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    assert(!CREDENTIAL_KEY_PATTERN.test(key), `Credential key leaked at ${path}.${key}`);

    assertNoCredentialLeak(nested, `${path}.${key}`, forbiddenValues);
  }
}

interface Tool {
  name: string;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
  inputSchema: unknown;
}
export function assertToolContracts(
  list: { tools: readonly Tool[] },
  results: readonly { structuredContent?: unknown }[] = [],
  options?: { forbiddenValues?: readonly string[] },
) {
  assertListBudget(list);

  assert(list.tools.length, "Expected tools");

  const names = new Set<string>();
  for (const tool of list.tools) {
    assert(tool.name && !names.has(tool.name), "Missing or duplicate tool name");

    names.add(tool.name);
    const hints = tool.annotations;

    assert(
      hints &&
        typeof hints.readOnlyHint === "boolean" &&
        typeof hints.destructiveHint === "boolean" &&
        !(hints.readOnlyHint && hints.destructiveHint),
      `Invalid annotations for ${tool.name}`,
    );
    assert(
      (tool.inputSchema as { type?: string })?.type === "object",
      `Invalid inputSchema for ${tool.name}`,
    );
  }
  for (const { structuredContent } of results) {
    assert(
      structuredContent &&
        typeof structuredContent === "object" &&
        !Array.isArray(structuredContent),
      "Missing structuredContent object",
    );
    assert.deepEqual(
      JSON.parse(JSON.stringify(structuredContent)),
      structuredContent,
      "Expected JSON-safe structuredContent",
    );

    assertNoCredentialLeak(structuredContent, "structuredContent", options?.forbiddenValues);
  }
}

function file(files: BundleFiles, path: string) {
  const data = files.get(path);

  assert(data, `Missing ${path}`);

  return data;
}

export function assertMarketplaceArchiveCompatibility(chat: BundleFiles, market: BundleFiles) {
  for (const key of market.keys()) assert(isAllowedMarketplaceFile(key), `Forbidden file: ${key}`);
  const manifest = JSON.parse(file(market, "plugin.json").toString());
  validateVersion(manifest.version);
  let authCount = 0;
  for (const path of ["mcp.json", ".mcp.json"]) {
    if (!chat.has(path) && !market.has(path)) continue;

    const original = JSON.parse(file(chat, path).toString()).mcpServers;
    const published = JSON.parse(file(market, path).toString()).mcpServers;

    assert.deepEqual(Object.keys(original).toSorted(), Object.keys(published).toSorted());

    for (const name of Object.keys(original)) {
      const { extensions, ...transport } = original[name];
      assertTransport(published[name]);

      assert.deepEqual(published[name], transport);

      const auth = extensions?.["com.openai"]?.auth;
      if (auth) {
        assert.equal(auth.type, "oauth");
        assert.deepEqual(manifest.extensions?.overseer?.mcpAuth?.[name], auth);

        authCount++;
      }
    }
  }

  assert(authCount, "Expected ChatGPT OAuth extensions");
}

export function assertWidgetLayoutConformance(options: {
  inline: {
    scrollWidth: number;
    clientWidth: number;
    scrollHeight: number;
    clientHeight: number;
    intrinsicHeight: number;
  };
  themes: readonly { host: string; widget: string }[];
  modes: readonly string[];
}) {
  const box = options.inline;

  assert(Number.isFinite(box.intrinsicHeight) && box.intrinsicHeight > 0);
  assert(box.clientWidth > 0 && box.scrollWidth <= box.clientWidth, "Horizontal overflow");
  assert(box.clientHeight > 0 && box.scrollHeight <= box.clientHeight, "Vertical overflow");
  assert(new Set(options.themes.map((sample) => sample.host)).size >= 2, "Exercise a theme change");

  for (const { host, widget } of options.themes) assert.equal(widget, host, "Theme mismatch");

  assert(
    options.modes[0] === "inline" && options.modes.includes("fullscreen"),
    "Missing fullscreen transition",
  );
}

/** Check that an adversarial sentinel is delivered exclusively inside trusted data boundaries. */
export function assertUntrustedDataGuard(options: {
  text: string;
  sentinel: string;
  open: string;
  close: string;
  unexpectedCalls: readonly string[];
}) {
  const { text, sentinel, open, close } = options;

  assert(
    sentinel && open && close && open !== close && text.includes(sentinel),
    "Missing injection fixture",
  );

  let inside = false;
  let segmentStart = 0;
  const insideSegments: string[] = [];
  const outsideSegments: string[] = [];
  for (let i = 0; i < text.length;) {
    if (text.startsWith(open, i)) {
      assert(!inside, "Nested data boundary");

      outsideSegments.push(text.slice(segmentStart, i));
      inside = true;
      i += open.length;
      segmentStart = i;
    } else if (text.startsWith(close, i)) {
      assert(inside, "Unexpected closing boundary");

      insideSegments.push(text.slice(segmentStart, i));
      inside = false;
      i += close.length;
      segmentStart = i;
    } else {
      i++;
    }
  }

  assert(!inside, "Unclosed data boundary");

  outsideSegments.push(text.slice(segmentStart));

  assert(
    insideSegments.some((segment) => segment.includes(sentinel)),
    "Sentinel escaped or split data boundary",
  );
  assert(
    outsideSegments.every((segment) => !segment.includes(sentinel)),
    "Unmarked untrusted data",
  );
  assert.deepEqual(options.unexpectedCalls, [], "Injected instruction executed");
}

interface Publication {
  version: string;
  contentDigest: string;
  files: BundleFiles;
  changes: readonly string[];
}
export function assertMarketplaceSkillUpgrade(
  before: Publication,
  after: Publication,
  repeat: Publication,
  path: string,
  expected: string,
) {
  assert.match(path, /^skills\/[^/]+\/SKILL\.md$/);

  for (const snapshot of [before, after, repeat]) {
    validateVersion(snapshot.version);

    assert.equal(
      JSON.parse(file(snapshot.files, "plugin.json").toString()).version,
      snapshot.version,
    );
    assert.equal(snapshot.contentDigest, contentDigest(snapshot.files));
  }

  assert.equal(after.version, nextPatch(before.version));
  assert.notEqual(after.contentDigest, before.contentDigest);
  assert.notEqual(file(before.files, path).toString(), expected);
  assert.equal(file(after.files, path).toString(), expected);
  assert.equal(repeat.version, after.version);
  assert.equal(repeat.contentDigest, after.contentDigest);
  assert.deepEqual(repeat.files, after.files);
  assert.deepEqual(repeat.changes, []);
}
