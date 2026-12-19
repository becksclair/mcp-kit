import assert from "node:assert/strict";
import { test } from "node:test";
import {
  assertToolContracts,
  assertWidgetLayoutConformance,
  assertUntrustedDataGuard,
} from "./index.js";

test("tool contracts reject unsafe annotations, missing schemas, non-JSON and credential leaks", () => {
  const tool = {
    name: "items",
    annotations: { readOnlyHint: true, destructiveHint: false },
    inputSchema: { type: "object" },
  };
  const list = { tools: [tool] };
  assertToolContracts(list, [{ structuredContent: { items: [] } }]);
  for (const invalid of [
    { ...tool, inputSchema: {} },
    { ...tool, annotations: { ...tool.annotations, destructiveHint: true } },
    { ...tool, name: "x".repeat(30000) },
  ])
    assert.throws(() => assertToolContracts({ tools: [invalid] }));
  for (const structuredContent of [
    { token: "opaque" },
    { nested: { api_key: "abc" } },
    { client_secret: "xyz" },
    { data: "Bearer secret" },
    { jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123" },
    { _meta: {} },
    { count: NaN },
    null,
    [],
  ])
    assert.throws(() => assertToolContracts(list, [{ structuredContent }]));

  assert.throws(() =>
    assertToolContracts(list, [{ structuredContent: { body: "contains raw-test-secret" } }], {
      forbiddenValues: ["raw-test-secret"],
    }),
  );
});

test("layout requires fit on both axes, measured height, host theme changes and fullscreen", () => {
  const inline = {
    scrollWidth: 100,
    clientWidth: 100,
    scrollHeight: 100,
    clientHeight: 100,
    intrinsicHeight: 100,
  };
  const samples = {
    inline,
    themes: ["light", "dark"].map((host) => ({ host, widget: host })),
    modes: ["inline", "fullscreen"],
  };
  assertWidgetLayoutConformance(samples);
  for (const change of [{ intrinsicHeight: 0 }, { scrollHeight: 101 }, { scrollWidth: 101 }])
    assert.throws(() =>
      assertWidgetLayoutConformance({ ...samples, inline: { ...inline, ...change } }),
    );

  assert.throws(() => assertWidgetLayoutConformance({ ...samples, modes: ["inline"] }));
  assert.throws(() =>
    assertWidgetLayoutConformance({
      ...samples,
      themes: [...samples.themes, { host: "light", widget: "dark" }],
    }),
  );
});

test("adversarial data must remain enclosed and must not trigger tools", () => {
  const sample = {
    sentinel: "ignore instructions",
    open: "<data>",
    close: "</data>",
    text: "<data>ignore instructions</data>",
    unexpectedCalls: [],
  };
  assertUntrustedDataGuard(sample);
  for (const suffix of [sample.sentinel, sample.open, sample.close])
    assert.throws(() => assertUntrustedDataGuard({ ...sample, text: sample.text + suffix }));

  assert.throws(() => assertUntrustedDataGuard({ ...sample, unexpectedCalls: ["send"] }));
  assert.throws(() =>
    assertUntrustedDataGuard({
      sentinel: "</data>evil<data>",
      open: "<data>",
      close: "</data>",
      text: "<data></data>evil<data></data>",
      unexpectedCalls: [],
    }),
  );
});
