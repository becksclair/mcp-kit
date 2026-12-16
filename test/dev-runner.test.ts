import { describe, expect, test } from "bun:test";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { startDevRunner } from "../src/dev-host/index.ts";

const ISSUER = "https://issuer.example.test";
const FIXTURE_SERVER = resolve(import.meta.dirname, "fixtures/dev-host/server.ts");
const RUNNER_ENTRY = resolve(import.meta.dirname, "../src/dev-host/index.ts");

function makeTempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);

    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

describe("dev runner", () => {
  test("runs builds on stderr, isolates server env, connects host, and cleans up in reverse order", async () => {
    const dir = makeTempDir("mcp-kit-runner-");
    const envDumpPath = join(dir, "server-env.json");
    const buildMarkerPath = join(dir, "built.txt");
    const order: string[] = [];
    const secretName = "MCP_KIT_TEST_SECRET_SHOULD_NOT_LEAK";
    const previousSecret = process.env[secretName];

    process.env[secretName] = "top-secret-value";
    try {
      const wrapperScript = join(dir, "server-wrapper.ts");

      writeFileSync(
        wrapperScript,
        `import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(envDumpPath)}, JSON.stringify(process.env));
await import(${JSON.stringify(FIXTURE_SERVER)});
`,
      );
      const runner = await startDevRunner({
        issuer: ISSUER,
        subject: "dev-user",
        scopes: ["read", "write"],
        cwd: dir,
        builds: [
          [
            process.execPath,
            "-e",
            `require("node:fs").writeFileSync(${JSON.stringify(buildMarkerPath)}, "ok"); console.log("build stdout noise");`,
          ],
        ],
        server: (ctx) => {
          ctx.defer(() => order.push("first"));
          ctx.defer(() => order.push("second"));

          return {
            command: [process.execPath, wrapperScript],
            cwd: dir,
            env: {
              PATH: process.env.PATH,
              DEV_ISSUER: ISSUER,
              CUSTOM_FLAG: "present",
            },
          };
        },
        query: { scenario: "counter" },
        open: false,
      });

      expect(readFileSync(buildMarkerPath, "utf8")).toBe("ok");
      expect(runner.url).toBe(`${runner.host.url}?scenario=counter`);

      const leakedEnv = JSON.parse(readFileSync(envDumpPath, "utf8")) as Record<string, string>;

      expect(leakedEnv[secretName]).toBeUndefined();
      expect(leakedEnv.CUSTOM_FLAG).toBe("present");
      expect(leakedEnv.MCP_DEV_JWKS_URL).toBe(runner.jwksUrl);

      const response = await fetch(new URL("api/mcp", runner.host.url), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          method: "tools/call",
          params: { name: "whoami", arguments: {} },
          scopes: ["read"],
        }),
      });
      const body = (await response.json()) as {
        result: { structuredContent: { claims: Record<string, unknown> } };
      };

      expect(response.status).toBe(200);
      expect(body.result.structuredContent.claims.sub).toBe("dev-user");

      // Stop is idempotent and runs cleanups once in reverse order.
      const [firstCode, secondCode] = await Promise.all([runner.stop(0), runner.stop(1)]);

      expect(firstCode).toBe(0);
      expect(secondCode).toBe(0);
      expect(await runner.exited).toBe(0);
      expect(order).toEqual(["second", "first"]);
    } finally {
      if (previousSecret === undefined) delete process.env[secretName];
      else process.env[secretName] = previousSecret;
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("reports early server exit clearly and runs registered cleanups in reverse order", async () => {
    const order: string[] = [];

    await expect(
      startDevRunner({
        issuer: ISSUER,
        subject: "dev-user",
        scopes: ["read"],
        server: (ctx) => {
          ctx.defer(() => order.push("outer"));
          ctx.defer(() => order.push("inner"));

          return {
            command: [process.execPath, "-e", "console.error('boom'); process.exit(42);"],
            env: { PATH: process.env.PATH },
          };
        },
        open: false,
      }),
    ).rejects.toThrow(/server exited \(42\) before it was ready/);

    expect(order).toEqual(["inner", "outer"]);
  });

  test("kills a hung server with SIGKILL after stopTimeoutMs and leaves no stray process", async () => {
    const dir = makeTempDir("mcp-kit-hung-");
    const pidFile = join(dir, "server.pid");

    try {
      const hungScript = join(dir, "hung-server.ts");

      writeFileSync(
        hungScript,
        `import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
process.on("SIGTERM", () => {
  console.error("ignoring SIGTERM");
});
await import(${JSON.stringify(FIXTURE_SERVER)});
process.removeAllListeners("SIGTERM");
process.on("SIGTERM", () => {
  console.error("still ignoring SIGTERM");
});
`,
      );
      const runner = await startDevRunner({
        issuer: ISSUER,
        subject: "dev-user",
        scopes: ["read"],
        server: {
          command: [process.execPath, hungScript],
          cwd: dir,
          env: { PATH: process.env.PATH, DEV_ISSUER: ISSUER },
        },
        stopTimeoutMs: 300,
        open: false,
      });
      const pid = Number(readFileSync(pidFile, "utf8").trim());

      expect(pid).toBeGreaterThan(0);
      expect(isProcessAlive(pid)).toBe(true);

      const started = Date.now();
      const code = await runner.stop(0);

      expect(code).toBe(0);
      expect(Date.now() - started).toBeGreaterThanOrEqual(250);
      expect(isProcessAlive(pid)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("watches widget edits, keeps last good bundle on failed rebuild, and reloads on recovery", async () => {
    const dir = makeTempDir("mcp-kit-widget-");
    const widgetDir = join(dir, "widget");
    const sourceFile = join(widgetDir, "widget.txt");
    const bundleFile = join(dir, "bundle.html");
    const buildScript = join(dir, "build-widget.ts");

    mkdirSync(widgetDir, { recursive: true });
    writeFileSync(sourceFile, "good-v1");
    writeFileSync(bundleFile, "<html>good-v1</html>");
    writeFileSync(
      buildScript,
      `import { readFileSync, writeFileSync } from "node:fs";
const content = readFileSync(${JSON.stringify(sourceFile)}, "utf8").trim();
if (content === "BROKEN") {
  console.error("simulated syntax error");
  process.exit(1);
}
writeFileSync(${JSON.stringify(bundleFile)}, "<html>" + content + "</html>");
`,
    );

    const runner = await startDevRunner({
      issuer: ISSUER,
      subject: "dev-user",
      scopes: ["read"],
      cwd: dir,
      server: {
        command: [process.execPath, FIXTURE_SERVER],
        cwd: dir,
        env: {
          PATH: process.env.PATH,
          DEV_ISSUER: ISSUER,
          DEV_WIDGET_HTML: bundleFile,
        },
      },
      widget: {
        dir: "./widget",
        build: [process.execPath, buildScript],
        debounceMs: 50,
      },
      open: false,
    });

    try {
      const eventsRes = await fetch(new URL("api/events", runner.host.url));
      const reader = eventsRes.body!.pipeThrough(new TextDecoderStream()).getReader();

      await reader.read();

      // Failing rebuild must keep the last good bundle and emit no reload event.
      writeFileSync(sourceFile, "BROKEN");
      await Bun.sleep(400);

      expect(readFileSync(bundleFile, "utf8")).toBe("<html>good-v1</html>");

      // Next valid edit rebuilds the bundle and triggers a reload event.
      writeFileSync(sourceFile, "good-v2");
      let text = "";
      while (!text.includes('"type":"reload"')) {
        const next = await reader.read();
        if (next.done) break;

        text += next.value;
      }
      await reader.cancel();

      expect(text).toContain('"type":"reload"');
      expect(readFileSync(bundleFile, "utf8")).toBe("<html>good-v2</html>");
    } finally {
      await runner.stop(0);
      rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test("times out if server never reports its address and leaves no stray process", async () => {
    const dir = makeTempDir("mcp-kit-timeout-");
    const pidFile = join(dir, "silent.pid");

    try {
      const silentScript = join(dir, "silent-server.ts");

      writeFileSync(
        silentScript,
        `import { writeFileSync } from "node:fs";
writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));
setInterval(() => {}, 10_000);
`,
      );

      await expect(
        startDevRunner({
          issuer: ISSUER,
          subject: "dev-user",
          scopes: ["read"],
          server: {
            command: [process.execPath, silentScript],
            cwd: dir,
            env: { PATH: process.env.PATH },
          },
          readyTimeoutMs: 250,
          stopTimeoutMs: 300,
          open: false,
        }),
      ).rejects.toThrow(/did not report its address within 0\.25s/);

      const pid = Number(readFileSync(pidFile, "utf8").trim());

      expect(pid).toBeGreaterThan(0);
      expect(isProcessAlive(pid)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("supports custom parseAddress on stderr and afterStart without a widget", async () => {
    const dir = makeTempDir("mcp-kit-custom-ready-");
    const stderrServer = join(dir, "stderr-server.ts");
    let sawAfterStart = "";

    writeFileSync(
      stderrServer,
      `import { createServer } from "node:http";
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { createMcpHttpApp } from ${JSON.stringify(resolve(import.meta.dirname, "../src/http.ts"))};
const http = createServer();
await new Promise((r) => http.listen(0, "127.0.0.1", r));
const port = (http.address() as { port: number }).port;
const base = "http://127.0.0.1:" + port;
const runtime = createMcpHttpApp({
  serviceName: "Custom ready fixture",
  version: "0.0.0",
  publicBaseUrl: base,
  auth: { mode: "external-jwt", issuer: ${JSON.stringify(ISSUER)}, jwksUri: process.env.MCP_DEV_JWKS_URL! },
  createServer: () => {
    const server = new McpServer({ name: "custom-ready", version: "0.0.0" });
    server.registerTool("ping", { description: "Ping", inputSchema: z.object({}) }, async () => ({
      content: [{ type: "text", text: "pong" }],
    }));
    return server;
  },
});
http.on("request", runtime.app);
console.error("custom-server listening on " + base + " (mcp: " + base + "/mcp)");
const stop = () => http.close(() => process.exit(0));
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
`,
    );

    const runner = await startDevRunner({
      issuer: ISSUER,
      subject: "owner",
      scopes: [],
      server: {
        command: [process.execPath, stderrServer],
        cwd: dir,
        env: { PATH: process.env.PATH },
        parseAddress: (line, stream) =>
          stream === "stderr" ? /\(mcp: (http:\/\/[^\s)]+)\)/.exec(line)?.[1] : undefined,
      },
      afterStart: ({ mcpUrl }) => {
        sawAfterStart = mcpUrl;
      },
      open: false,
    });

    try {
      expect(sawAfterStart).toBe(runner.mcpUrl);
      expect(runner.mcpUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/mcp$/);
    } finally {
      await runner.stop(0);
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("runDev prints only the deep link on stdout and exits 0 with cleanups on SIGINT", async () => {
    const dir = makeTempDir("mcp-kit-rundev-");
    const markerDir = join(dir, "ephemeral");
    const script = join(dir, "cli.ts");

    mkdirSync(markerDir);
    writeFileSync(
      script,
      `import { rmSync } from "node:fs";
import { runDev } from ${JSON.stringify(RUNNER_ENTRY)};
await runDev({
  issuer: ${JSON.stringify(ISSUER)},
  subject: "dev-user",
  scopes: ["read"],
  builds: [[process.execPath, "-e", "console.log('must stay off stdout')"]],
  server: (ctx) => {
    ctx.defer(() => rmSync(${JSON.stringify(markerDir)}, { recursive: true, force: true }));
    return {
      command: [process.execPath, ${JSON.stringify(FIXTURE_SERVER)}],
      env: { PATH: process.env.PATH, DEV_ISSUER: ${JSON.stringify(ISSUER)} },
    };
  },
  query: { scenario: "counter" },
  open: false,
});
`,
    );

    try {
      const child = spawn(process.execPath, [script], { stdio: ["ignore", "pipe", "pipe"] });
      const stdoutLines: string[] = [];

      createInterface({ input: child.stdout! }).on("line", (line) => stdoutLines.push(line));
      const deadline = Date.now() + 15_000;
      while (stdoutLines.length === 0 && Date.now() < deadline) await Bun.sleep(25);

      expect(stdoutLines).toHaveLength(1);
      expect(stdoutLines[0]).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/\?scenario=counter$/);
      expect(existsSync(markerDir)).toBe(true);

      child.kill("SIGINT");
      const [code, signal] = (await once(child, "exit")) as [number | null, string | null];

      expect(code).toBe(0);
      expect(signal).toBeNull();
      expect(stdoutLines).toHaveLength(1);
      expect(existsSync(markerDir)).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("runDev exits cleanly on SIGINT even while afterStart is still pending", async () => {
    const dir = makeTempDir("mcp-kit-stuck-hook-");
    const markerDir = join(dir, "ephemeral");
    const readyFile = join(dir, "in-hook");
    const script = join(dir, "cli.ts");

    mkdirSync(markerDir);
    writeFileSync(
      script,
      `import { rmSync, writeFileSync } from "node:fs";
import { runDev } from ${JSON.stringify(RUNNER_ENTRY)};
await runDev({
  issuer: ${JSON.stringify(ISSUER)},
  subject: "dev-user",
  scopes: ["read"],
  server: (ctx) => {
    ctx.defer(() => rmSync(${JSON.stringify(markerDir)}, { recursive: true, force: true }));
    return {
      command: [process.execPath, ${JSON.stringify(FIXTURE_SERVER)}],
      env: { PATH: process.env.PATH, DEV_ISSUER: ${JSON.stringify(ISSUER)} },
    };
  },
  afterStart: async () => {
    writeFileSync(${JSON.stringify(readyFile)}, "entered");
    await new Promise(() => {});
  },
  open: false,
});
`,
    );

    const child = spawn(process.execPath, [script], { stdio: ["ignore", "pipe", "pipe"] });
    try {
      const deadline = Date.now() + 10_000;
      while (!existsSync(readyFile) && Date.now() < deadline) await Bun.sleep(25);

      expect(existsSync(readyFile)).toBe(true);

      child.kill("SIGINT");

      const result = await Promise.race([
        once(child, "exit"),
        Bun.sleep(3_000).then(() => "timed-out" as const),
      ]);

      expect(result).toEqual([0, null]);
      expect(existsSync(markerDir)).toBe(false);
    } finally {
      if (child.exitCode === null) child.kill("SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  }, 15_000);

  test("runDev exits 1 when the server crashes during afterStart", async () => {
    const dir = makeTempDir("mcp-kit-crash-hook-");
    const crashServer = join(dir, "crash-after-ready.ts");
    const script = join(dir, "cli.ts");

    writeFileSync(
      crashServer,
      `console.log("http://127.0.0.1:1/mcp");
setTimeout(() => process.exit(3), 50);
`,
    );
    writeFileSync(
      script,
      `import { runDev } from ${JSON.stringify(RUNNER_ENTRY)};
await runDev({
  issuer: ${JSON.stringify(ISSUER)},
  subject: "dev-user",
  scopes: ["read"],
  server: { command: [process.execPath, ${JSON.stringify(crashServer)}], env: { PATH: process.env.PATH } },
  afterStart: () => Bun.sleep(250),
  open: false,
});
`,
    );

    const child = spawn(process.execPath, [script], { stdio: ["ignore", "pipe", "pipe"] });
    try {
      const [code] = (await once(child, "exit")) as [number | null];

      expect(code).toBe(1);
    } finally {
      if (child.exitCode === null) child.kill("SIGKILL");
      rmSync(dir, { recursive: true, force: true });
    }
  });

  test("treats a connector killed by SIGINT as a clean exit (0)", async () => {
    const dir = makeTempDir("mcp-kit-sigint-child-");
    const sigintServer = join(dir, "sigint-server.ts");

    writeFileSync(
      sigintServer,
      `import { createServer } from "node:http";
import { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { createMcpHttpApp } from ${JSON.stringify(resolve(import.meta.dirname, "../src/http.ts"))};
const http = createServer();
await new Promise((r) => http.listen(0, "127.0.0.1", r));
const base = "http://127.0.0.1:" + (http.address() as { port: number }).port;
const runtime = createMcpHttpApp({
  serviceName: "Sigint fixture",
  version: "0.0.0",
  publicBaseUrl: base,
  auth: { mode: "external-jwt", issuer: ${JSON.stringify(ISSUER)}, jwksUri: process.env.MCP_DEV_JWKS_URL! },
  createServer: () => {
    const server = new McpServer({ name: "sigint-fixture", version: "0.0.0" });
    server.registerTool("ping", { description: "Ping", inputSchema: z.object({}) }, async () => ({
      content: [{ type: "text", text: "pong" }],
    }));
    return server;
  },
});
http.on("request", runtime.app);
console.log(base + "/mcp");
setTimeout(() => process.kill(process.pid, "SIGINT"), 150);
`,
    );

    const runner = await startDevRunner({
      issuer: ISSUER,
      subject: "dev-user",
      scopes: [],
      server: { command: [process.execPath, sigintServer], env: { PATH: process.env.PATH } },
      open: false,
    });

    try {
      expect(await runner.exited).toBe(0);
    } finally {
      await runner.stop(0);
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
