// Browser proof for the dev host: a real Chromium page against a spawned synthetic connector.
// Run with `bun run test:browser` (needs `bunx playwright install chromium` once). Set
// DEV_HOST_SCREENSHOTS=<dir> to keep screenshots.
import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium } from "playwright";
import type { Browser, FrameLocator, Page } from "playwright";
import { startDevHost } from "../src/dev-host/index.ts";
import type { DevHost } from "../src/dev-host/index.ts";
import { startFixture } from "./fixtures/dev-host/spawn.ts";
import type { Fixture } from "./fixtures/dev-host/spawn.ts";

const WIDGET_URI = "ui://counter/widget.html";
// Replacement patterns and markup that must reach the widget verbatim.
const NOTE = "R$&D tex $$x$$ bash $'\\n' <!--<script> </script>";
const screenshots = process.env.DEV_HOST_SCREENSHOTS;
const temp = mkdtempSync(join(tmpdir(), "dev-host-browser-"));
const widgetPath = join(temp, "widget.html");

let browser: Browser;
let host: DevHost;
let fixture: Fixture;
let page: Page;
let pageErrors: string[];

async function calls(): Promise<Record<string, number>> {
  const response = await fetch(new URL("api/mcp", host.url), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      method: "tools/call",
      params: { name: "stats", arguments: {} },
      scopes: ["read"],
    }),
  });
  const body = (await response.json()) as {
    result: { structuredContent: { calls: Record<string, number> } };
  };

  return body.result.structuredContent.calls;
}

async function until<T>(read: () => Promise<T>, done: (value: T) => boolean): Promise<void> {
  const deadline = Date.now() + 15_000;
  let value = await read();
  while (!done(value)) {
    if (Date.now() > deadline) throw new Error(`timed out; last value ${JSON.stringify(value)}`);

    await Bun.sleep(100);
    value = await read();
  }
}

async function settled(target = page): Promise<string> {
  await target.waitForFunction(
    () => document.documentElement.dataset.harnessState !== "loading",
    null,
    {
      timeout: 30_000,
    },
  );

  return (await target.locator("html").getAttribute("data-harness-state"))!;
}

function widget(target = page): FrameLocator {
  return target.frameLocator("#stage iframe").frameLocator("iframe");
}

async function open(query: string): Promise<string> {
  await page.goto(`${host.url}${query}`);

  return settled();
}

async function shot(name: string): Promise<void> {
  if (!screenshots) return;

  mkdirSync(screenshots, { recursive: true });
  await page.screenshot({ path: join(screenshots, `${name}.png`), fullPage: true });
}

beforeAll(async () => {
  copyFileSync(new URL("./fixtures/dev-host/widget.html", import.meta.url), widgetPath);
  host = await startDevHost({
    issuer: "https://issuer.example.test",
    subject: "dev-user",
    scopes: ["read", "write"],
    scenarios: [
      { id: "counter", label: "Counter", tool: "show_counter", args: { step: 2, label: "fancy" } },
      {
        id: "canned",
        label: "Canned",
        uri: WIDGET_URI,
        result: { structuredContent: { count: 42, label: "plain" } },
      },
      {
        id: "csp-probe",
        uri: WIDGET_URI,
        result: { structuredContent: { count: 1, probeCsp: true } },
      },
      { id: "missing-tool", tool: "does_not_exist" },
      { id: "dollars", uri: WIDGET_URI, result: { structuredContent: { count: 3, note: NOTE } } },
    ],
  });
  fixture = await startFixture(host.jwksUrl, { DEV_WIDGET_HTML: widgetPath });
  await host.connect(fixture.mcpUrl);
  browser = await chromium.launch();
});

afterAll(async () => {
  await browser?.close();
  await host?.close();
  fixture?.stop();
  rmSync(temp, { recursive: true, force: true });
});

beforeEach(async () => {
  page?.context().close();
  page = await (await browser.newContext({ viewport: { width: 1280, height: 900 } })).newPage();
  pageErrors = [];
  page.on("pageerror", (error) => pageErrors.push(String(error)));
  page.on("console", (message) => {
    if (message.type() === "error") pageErrors.push(message.text());
  });
});

describe("dev host page", () => {
  test("starts with an obvious next action", async () => {
    expect(await open("")).toBe("ready");

    const action = page.locator("#start-action");

    expect(await action.textContent()).toBe("Run Counter");

    await shot("getting-started");

    await action.click();

    expect(await settled()).toBe("ready");
    expect(await widget().locator("#count").getAttribute("data-count")).toMatch(/^\d+$/);
  });

  for (const dialect of ["apps", "openai"] as const) {
    test(`${dialect} dialect renders the scenario result and bridges widget tool calls`, async () => {
      const before = (await calls()).show_counter ?? 0;

      expect(await open(`?scenario=counter&dialect=${dialect}`)).toBe("ready");
      expect((await calls()).show_counter).toBe(before + 1);

      const frame = widget();

      expect(await frame.locator("#dialect").textContent()).toBe(
        dialect === "apps" ? "MCP Apps" : "window.openai",
      );

      const count = Number(await frame.locator("#count").getAttribute("data-count"));

      expect(count).toBeGreaterThan(0);
      expect(
        await frame.locator("img").evaluate((image: HTMLImageElement) => image.naturalWidth),
      ).toBeGreaterThan(0);

      await frame.locator("#bump").click();
      await until(
        () => frame.locator("#status").textContent(),
        (value) => value === "bumped",
      );

      expect(Number(await frame.locator("#count").getAttribute("data-count"))).toBe(count + 1);
      expect((await calls()).show_counter).toBe(before + 2);

      const channels = await page.locator("#log li").evaluateAll((items) =>
        items.map((item) => {
          const summary = item.cloneNode(true) as HTMLElement;
          summary.querySelector("details")?.remove();

          return `${(item as HTMLElement).dataset.channel} ${summary.textContent}`;
        }),
      );

      expect(
        channels.some((line) => line.startsWith("apps") && line.includes("ui/initialize")),
      ).toBe(true);

      if (dialect === "openai") {
        expect(
          channels.some((line) => line.startsWith("openai") && line.includes("callTool")),
        ).toBe(true);
        expect(channels.some((line) => line.includes("ui/notifications/tool-result"))).toBe(false);
      } else {
        expect(channels.some((line) => line.startsWith("openai"))).toBe(false);
        expect(channels.some((line) => line.includes("ui/notifications/tool-result"))).toBe(true);
      }

      await shot(`scenario-${dialect}`);

      expect(pageErrors).toEqual([]);
    });
  }

  for (const dialect of ["apps", "openai"] as const) {
    test(`${dialect}: replays the latest same-widget result the widget rendered`, async () => {
      expect(await open(`?scenario=counter&dialect=${dialect}`)).toBe("ready");

      const count = () => widget().locator("#count").textContent();
      const status = () => widget().locator("#status").textContent();
      const markStale = () =>
        widget()
          .locator("#count")
          .evaluate((element) => (element.textContent = "stale"));
      const reloadWithoutCalls = async (expected: string) => {
        const before = await calls();
        await markStale();
        host.reload();
        await until(count, (value) => value === expected);

        expect(await settled()).toBe("ready");
        expect(await calls()).toEqual(before);
      };
      const a = (await count())!;

      // isError results and results from tools without this widget are not adopted.
      await widget().locator("#fail").click();
      await until(status, (value) => value === "fail done");
      await widget().locator("#plain").click();
      await until(status, (value) => value === "plain done");
      await reloadWithoutCalls(a);

      // Two overlapping calls: the one the widget rendered last is replayed.
      const deliveries = await widget().locator("#deliveries").textContent();
      await widget().locator("#bump-twice").click();
      await until(status, (value) => value === "bumped twice");
      const b = (await count())!;

      // A later round trip is a barrier for anything the host pushed after the bumps.
      await widget().locator("#plain").click();
      await until(status, (value) => value === "plain done");

      expect(await widget().locator("#deliveries").textContent()).toBe(deliveries);

      await reloadWithoutCalls(b);
      const lines = await page.locator("#log li").allTextContents();

      expect(lines.some((line) => line.includes("show_counter result from the widget"))).toBe(true);

      const before = await calls();
      await page.locator("#reload-widget").click();

      expect(await settled()).toBe("ready");
      expect(await count()).toBe(b);

      await markStale();
      await page.locator("#replay").click();
      await until(count, (value) => value === b);

      expect(await calls()).toEqual(before);

      // Selecting the scenario again runs it fresh from the host.
      await page.locator('[data-scenario="counter"]').click();

      expect(await settled()).toBe("ready");
      expect(await count()).toBe(String(Number(b) + 2));
    });
  }

  test("canned scenarios render without calling a tool", async () => {
    const before = await calls();

    expect(await open("?scenario=canned&dialect=openai")).toBe("ready");
    expect(await widget().locator("#count").textContent()).toBe("42");
    expect(await calls()).toEqual(before);
  });

  test("?tool selects without calling; scope toggles change auth on the next call", async () => {
    const before = await calls();

    expect(await open("?tool=set_counter")).toBe("ready");
    expect(await calls()).toEqual(before);
    expect(await page.locator("#tool-heading").textContent()).toBe("set_counter");

    // Keyboard only: uncheck write, fill the field, submit with Enter.
    await page.locator('[data-scope="write"]').focus();
    await page.keyboard.press("Space");

    expect(await page.locator("#tool-scopes").textContent()).toBe("Signed with scope: read");

    await page.locator("#field-value").focus();
    await page.keyboard.type("5");
    await page.keyboard.press("Enter");
    const refusal = page.locator('[data-outcome="refused"]');
    await refusal.waitFor();

    expect(await refusal.textContent()).toContain("HTTP 403 (insufficient_scope");
    expect(await refusal.textContent()).toContain("Scope sent: read");
    expect(await settled()).toBe("ready");
    expect((await calls()).set_counter ?? 0).toBe(before.set_counter ?? 0);

    await shot("scope-refused");

    await page.locator('[data-scope="write"]').check();
    await page.locator("#tool-call").click();
    await page.locator('[data-outcome="ok"]').waitFor();

    expect(await settled()).toBe("ready");
    expect(await widget().locator("#count").textContent()).toBe("5");
  });

  test("forms follow the input schema", async () => {
    expect(await open("?tool=show_counter")).toBe("ready");
    expect(await page.locator("#field-step").getAttribute("type")).toBe("number");
    expect(await page.locator("#field-label option").allTextContents()).toEqual([
      "(not set)",
      "plain",
      "fancy",
    ]);
    expect(await page.locator("#field-loud").getAttribute("type")).toBe("checkbox");

    await page.locator("#field-step").fill("3");
    await page.locator("#field-label").selectOption({ label: "fancy" });
    await page.locator("#field-loud").check();

    expect(JSON.parse((await page.locator("#tool-args").textContent())!)).toEqual({
      step: 3,
      label: "fancy",
      loud: true,
    });

    await page.locator("#field-step").fill("1.5");
    await page.locator("#tool-call").click();

    expect(await page.locator('[data-outcome="refused"]').textContent()).toContain(
      "step is not a valid integer",
    );
    expect(await page.locator("#field-step").getAttribute("aria-invalid")).toBe("true");
  });

  test("forms resolve local $refs and nullable unions from schemars output", async () => {
    expect(await open("?tool=pick_scene")).toBe("ready");
    expect(await page.locator("#field-target").evaluate((element) => element.tagName)).toBe(
      "SELECT",
    );
    expect(await page.locator("#field-target option").allTextContents()).toEqual([
      "desk",
      "kitchen",
      "hallway",
    ]);
    expect(await page.locator("#field-scene option").allTextContents()).toEqual([
      "clock",
      "planet",
    ]);
    expect(await page.locator("#field-target").getAttribute("aria-required")).toBe("true");

    await page.locator("#field-scene").selectOption("planet");
    await page.locator("#field-target").selectOption("kitchen");
    await page.locator("#tool-call").click();
    await page.locator('[data-outcome="ok"]').waitFor();

    expect(JSON.parse((await page.locator("#tool-outcome pre").first().textContent())!)).toEqual({
      received: { scene: "planet", target: "kitchen" },
    });

    expect(await open("?tool=current_status")).toBe("ready");
    expect(await page.locator("#field-target option").allTextContents()).toEqual([
      "(not set)",
      "desk",
      "kitchen",
      "hallway",
    ]);
    expect(await page.locator("#field-target").getAttribute("aria-required")).toBeNull();

    await page.locator("#tool-call").click();
    await page.locator('[data-outcome="ok"]').waitFor();

    expect(JSON.parse((await page.locator("#tool-outcome pre").first().textContent())!)).toEqual({
      received: {},
    });

    expect(await open("?tool=recursive")).toBe("ready");
    expect(await page.locator("#field-node").evaluate((element) => element.tagName)).toBe(
      "TEXTAREA",
    );
  });

  test("reload re-reads the widget and replays the last result without calling the tool", async () => {
    expect(await open("?scenario=counter")).toBe("ready");

    const count = await widget().locator("#count").textContent();
    const before = await calls();

    writeFileSync(widgetPath, readFileSync(widgetPath, "utf8").replace("build 1", "build 2"));
    host.reload();
    await until(
      () => widget().locator("#build").textContent(),
      (value) => value === "build 2",
    );

    expect(await settled()).toBe("ready");
    expect(await widget().locator("#count").textContent()).toBe(count);
    expect(await calls()).toEqual(before);

    const restarted = await startFixture(host.jwksUrl, { DEV_WIDGET_HTML: widgetPath });
    try {
      await host.connect(restarted.mcpUrl);
      await until(
        () => page.locator("#connection").textContent(),
        (value) => String(value).includes(restarted.mcpUrl),
      );

      expect(await settled()).toBe("ready");
      expect(await widget().locator("#count").textContent()).toBe(count);
    } finally {
      await host.connect(fixture.mcpUrl);
      restarted.stop();
    }
  });

  test("theme, width and display mode reach the widget in both dialects", async () => {
    for (const dialect of ["apps", "openai"]) {
      expect(await open(`?scenario=canned&dialect=${dialect}&width=360`)).toBe("ready");
      expect(
        await page
          .locator(".frame-host")
          .evaluate((element) => element.getBoundingClientRect().width),
      ).toBe(360);

      await page.locator("#theme").selectOption("dark");
      await until(
        () => widget().locator("body").getAttribute("data-theme"),
        (value) => value === "dark",
      );

      expect(await page.locator("html").getAttribute("data-theme")).toBe("dark");

      await page.locator("#width").selectOption("768");

      expect(
        await page
          .locator(".frame-host")
          .evaluate((element) => element.getBoundingClientRect().width),
      ).toBe(768);

      await page.locator("#mode").selectOption("fullscreen");

      expect(await page.locator(".frame-host").getAttribute("class")).toContain("fullscreen");

      await shot(`fullscreen-${dialect}`);
      await page.keyboard.press("Escape");

      expect(await page.locator("#mode").inputValue()).toBe("inline");
      expect(page.url()).toContain("theme=dark");
      expect(page.url()).toContain("width=768");
    }
  });

  test("CSP violations and setup problems put the page in a deterministic error state", async () => {
    // The probe fetches during first render, so the run settles straight into error.
    expect(await open("?scenario=csp-probe")).toBe("error");
    expect(await page.locator("#harness-error").textContent()).toContain(
      "CSP violation: connect-src blocked http://127.0.0.1:9",
    );
    expect(await page.locator("#csp-violations li").count()).toBe(1);
    expect(await page.locator("#csp-policy").textContent()).toContain("default-src 'none'");

    await shot("csp-violation");

    expect(await open("?scenario=nope")).toBe("error");
    expect(await page.locator("#harness-error").textContent()).toBe('unknown scenario "nope"');
    expect(await open("?scenario=missing-tool")).toBe("error");
    expect(await page.locator("#harness-error").textContent()).toContain(
      "does_not_exist is not in tools/list",
    );
  });

  test("a failed run stays in error after a later call instead of hanging in loading", async () => {
    expect(await open("?scenario=csp-probe")).toBe("error");

    await page.locator('[data-tool="show_counter"]').click();
    await page.locator("#tool-call").click();
    await page.locator('[data-outcome="ok"]').waitFor();

    expect(await settled()).toBe("error");
    expect(await page.locator("#harness-error").textContent()).toContain("CSP violation");
  });

  test("tool data reaches window.openai verbatim", async () => {
    expect(await open("?scenario=dollars&dialect=openai")).toBe("ready");
    expect(await widget().locator("#dialect").textContent()).toBe("window.openai");
    expect(await widget().locator("#note").textContent()).toBe(NOTE);
  });

  test("waits for the connector before routing", async () => {
    const idle = await startDevHost({
      issuer: "https://issuer.example.test",
      subject: "dev-user",
      scopes: ["read"],
    });
    const connector = await startFixture(idle.jwksUrl);
    try {
      await page.goto(idle.url);

      expect(await page.locator("#start-text").textContent()).toContain("host.connect(mcpUrl)");
      expect(await page.locator("html").getAttribute("data-harness-state")).toBe("loading");

      await idle.connect(connector.mcpUrl);

      expect(await settled()).toBe("ready");
      expect(await page.locator("#start-action").textContent()).toBe("Open whoami");
    } finally {
      await idle.close();
      connector.stop();
    }
  });

  test("controls are labelled and reachable by keyboard", async () => {
    expect(await open("?scenario=counter")).toBe("ready");

    const unlabelled = await page
      .locator("input, select, textarea, button")
      .evaluateAll((elements) =>
        elements
          .filter((element) => (element as HTMLElement).offsetParent !== null)
          .filter((element) => {
            const control = element as HTMLInputElement;

            return !(
              control.labels?.length ||
              control.getAttribute("aria-label") ||
              control.textContent?.trim()
            );
          })
          .map((element) => element.outerHTML),
      );

    expect(unlabelled).toEqual([]);

    await page.keyboard.press("Tab");

    expect(await page.evaluate(() => document.activeElement?.textContent)).toBe(
      "Skip to main content",
    );

    await page.keyboard.press("Tab");

    expect(
      await page.evaluate(() => (document.activeElement as HTMLElement).dataset.scenario),
    ).toBe("counter");
  });
});
