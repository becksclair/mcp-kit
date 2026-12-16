import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { watch } from "node:fs";
import { resolve as resolvePath } from "node:path";
import { createInterface } from "node:readline";
import { startDevHost } from "./server.js";
import type { DevHost, Scenario } from "./server.js";

const DEFAULT_READY_TIMEOUT_MS = 15_000;
const DEFAULT_STOP_TIMEOUT_MS = 5_000;
const DEFAULT_WIDGET_DEBOUNCE_MS = 150;

export interface DevCommand {
  /** Executable and arguments, e.g. `["cargo", "build", "--locked"]`. */
  command: readonly [string, ...string[]];
  /** Working directory for this command. Defaults to `options.cwd` or `process.cwd()`. */
  cwd?: string;
  /** Environment override. Defaults to `process.env` for build and helper commands. */
  env?: Record<string, string | undefined>;
}

export type DevCommandInput = readonly [string, ...string[]] | DevCommand;

export interface DevWidgetOptions {
  /**
   * Source directory watched recursively for widget edits. Keep build outputs outside this
   * directory so rebuilds do not retrigger the watcher.
   */
  dir: string;
  /** Rebuild command run on changes. Output goes to stderr. */
  build: DevCommandInput;
  /** Debounce window in milliseconds. Defaults to 150. */
  debounceMs?: number;
}

export interface DevServerConfig {
  /**
   * Connector binary and arguments, e.g. `[resolve("target/debug/my-connector"), "dev"]`.
   * Relative executable paths resolve against `cwd`; pass an absolute path when `cwd` is a
   * temporary fixture directory.
   */
  command: readonly [string, ...string[]];
  /** Working directory for the connector process. Defaults to `options.cwd` or `process.cwd()`. */
  cwd?: string;
  /**
   * Exact environment passed to the connector process. Nothing is inherited from `process.env`
   * unless you include it explicitly. `MCP_DEV_JWKS_URL` is added automatically unless provided.
   */
  env: Record<string, string | undefined>;
  /**
   * Optional parser for the connector's ready address. Called for each stdout and stderr line
   * until it returns a non-empty URL string. By default, takes the last whitespace-separated word
   * of the first stdout line.
   */
  parseAddress?: (line: string, stream: "stdout" | "stderr") => string | undefined;
}

export interface DevStepContext {
  /** Registers a cleanup callback to run in reverse order on shutdown. */
  defer(cleanup: () => unknown): void;
  /** Runs a command with stdout and stderr sent to stderr; stopped on shutdown if still running. */
  run(command: DevCommandInput): Promise<boolean>;
  /** Writes a `dev: <message>` line to stderr. */
  log(message: string): void;
}

export interface DevServerContext extends DevStepContext {
  /** Loopback JWKS URL (`http://127.0.0.1:<port>/keys`) served by the dev host. */
  readonly jwksUrl: string;
  /** Loopback dev host URL (`http://127.0.0.1:<port>/`). */
  readonly hostUrl: string;
}

export interface DevReadyContext extends DevServerContext {
  /** Connector MCP URL reported at startup. */
  readonly mcpUrl: string;
}

export interface DevRunnerOptions {
  /** Exact `iss` claim the connector expects. */
  issuer: string;
  /** Exact `sub` claim the connector expects. */
  subject: string;
  /** Scopes the host page can grant. */
  scopes: string[];
  scenarios?: Scenario[];
  /** Host page port on 127.0.0.1. Defaults to an ephemeral port. */
  port?: number;
  /** Passed through to `startDevHost`. */
  requestTimeoutMs?: number;
  /** Default working directory for build and widget commands. Defaults to `process.cwd()`. */
  cwd?: string;
  /** Build commands run in order before starting the host and server. Output goes to stderr. */
  builds?: readonly DevCommandInput[];
  /**
   * Connector process configuration, or an async factory that sets up fixtures, registers cleanups
   * via `ctx.defer()`, and returns the process configuration.
   */
  server: DevServerConfig | ((ctx: DevServerContext) => DevServerConfig | Promise<DevServerConfig>);
  /**
   * Optional hook run after the connector reports its MCP URL and before the dev host connects
   * (for example, seeding a fixture session against the running server).
   */
  afterStart?: (ctx: DevReadyContext) => void | Promise<void>;
  /** Optional widget directory watcher. Omit when the connector has no widget. */
  widget?: DevWidgetOptions;
  /** Query parameters appended to the deep link URL (for example `{ scenario: "main" }`). */
  query?: Record<string, string>;
  /** Open the deep link in the default browser in `runDev`. Defaults to `true`. */
  open?: boolean;
  /** Milliseconds to wait for the connector's ready address. Defaults to 15000. */
  readyTimeoutMs?: number;
  /** Milliseconds between SIGTERM and SIGKILL when stopping child processes. Defaults to 5000. */
  stopTimeoutMs?: number;
  /** Optional AbortSignal to trigger a clean shutdown programmatically. */
  signal?: AbortSignal;
}

export interface DevRunner {
  /** Deep link URL with any configured query parameters applied. */
  readonly url: string;
  /** Connector MCP URL reported at startup. */
  readonly mcpUrl: string;
  /** Loopback JWKS URL served by the dev host. */
  readonly jwksUrl: string;
  /** Underlying dev host handle. */
  readonly host: DevHost;
  /** Resolves with the intended exit code once all cleanups have finished. */
  readonly exited: Promise<number>;
  /** Shuts down everything in reverse order exactly once. */
  stop(exitCode?: number): Promise<number>;
}

class ShutdownAbortError extends Error {
  constructor(readonly exitCode = 0) {
    super("dev runner stopped during startup");
  }
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function normalizeCommand(input: DevCommandInput, defaultCwd: string): DevCommand {
  if (Array.isArray(input)) {
    return { command: input as readonly [string, ...string[]], cwd: defaultCwd };
  }

  const spec = input as DevCommand;

  return {
    command: spec.command,
    cwd: spec.cwd ?? defaultCwd,
    ...(spec.env !== undefined && { env: spec.env }),
  };
}

function sanitizeEnv(env: Record<string, string | undefined>): Record<string, string> {
  const clean: Record<string, string> = {};
  for (const [key, value] of Object.entries(env)) {
    if (value !== undefined) clean[key] = value;
  }

  return clean;
}

function validateRunnerOptions(options: DevRunnerOptions): void {
  const { readyTimeoutMs, stopTimeoutMs, widget } = options;
  if (readyTimeoutMs !== undefined && !(Number.isInteger(readyTimeoutMs) && readyTimeoutMs > 0))
    throw new TypeError("startDevRunner: readyTimeoutMs must be a positive integer");
  if (stopTimeoutMs !== undefined && !(Number.isInteger(stopTimeoutMs) && stopTimeoutMs > 0))
    throw new TypeError("startDevRunner: stopTimeoutMs must be a positive integer");
  if (
    widget?.debounceMs !== undefined &&
    !(Number.isInteger(widget.debounceMs) && widget.debounceMs >= 0)
  )
    throw new TypeError("startDevRunner: widget.debounceMs must be a non-negative integer");
}

function stopChild(child: ChildProcess, timeoutMs: number): Promise<void> {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return Promise.resolve();

  return new Promise<void>((resolve) => {
    let settled = false;
    const finish = () => {
      if (settled) return;

      settled = true;
      clearTimeout(timer);
      resolve();
    };

    child.once("exit", finish);
    child.once("error", finish);

    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        finish();
      }
    }, timeoutMs);
    timer.unref();

    try {
      child.kill("SIGTERM");
    } catch {
      finish();
    }
  });
}

function logDev(message: string): void {
  console.error(`dev: ${message}`);
}

function openBrowser(url: string): void {
  const command = process.platform === "darwin" ? "open" : "xdg-open";
  const child = spawn(command, [url], { stdio: "ignore", detached: true });

  child.on("error", (error) => logDev(`could not open a browser: ${error.message}`));
  child.unref();
}

/**
 * Starts the full local dev stack programmatically without registering global signal handlers or
 * calling `process.exit`. Runs builds with output on stderr, starts the dev host and isolated
 * connector process, connects the host, optionally watches the widget directory, and tears
 * everything down in reverse order on `stop()`, `options.signal`, server exit, or startup error.
 */
export async function startDevRunner(options: DevRunnerOptions): Promise<DevRunner> {
  validateRunnerOptions(options);

  const defaultCwd = options.cwd ?? process.cwd();
  const readyTimeoutMs = options.readyTimeoutMs ?? DEFAULT_READY_TIMEOUT_MS;
  const stopTimeoutMs = options.stopTimeoutMs ?? DEFAULT_STOP_TIMEOUT_MS;
  const cleanups: (() => unknown)[] = [];
  const lateCleanups: Promise<unknown>[] = [];
  const activeChildren = new Set<ChildProcess>();
  let stopping = false;
  let shutdownPromise: Promise<number> | undefined;
  let resolveExited!: (code: number) => void;
  const exited = new Promise<number>((resolve) => {
    resolveExited = resolve;
  });

  const defer = (cleanup: () => unknown) => {
    if (stopping) {
      lateCleanups.push(
        Promise.resolve()
          .then(() => cleanup())
          .catch((error: unknown) => logDev(`cleanup failed: ${errorMessage(error)}`)),
      );

      return;
    }

    cleanups.push(cleanup);
  };

  const raceShutdown = <T>(promise: Promise<T>): Promise<T> =>
    Promise.race([
      promise,
      exited.then((code) => {
        throw new ShutdownAbortError(code);
      }),
    ]);

  const stopActiveChildren = async () => {
    const running = [...activeChildren];
    activeChildren.clear();
    await Promise.all(running.map((child) => stopChild(child, stopTimeoutMs)));
  };

  const shutdown = (code: number): Promise<number> => {
    if (shutdownPromise) return shutdownPromise;

    stopping = true;
    shutdownPromise = (async () => {
      if (options.signal) options.signal.removeEventListener("abort", onAbort);
      await stopActiveChildren();
      for (const cleanup of cleanups.toReversed()) {
        try {
          await cleanup();
        } catch (error) {
          logDev(`cleanup failed: ${errorMessage(error)}`);
        }
      }
      if (lateCleanups.length > 0) await Promise.all(lateCleanups);
      resolveExited(code);

      return code;
    })();

    return shutdownPromise;
  };

  const onAbort = () => {
    void shutdown(0);
  };

  if (options.signal) {
    if (options.signal.aborted) {
      await shutdown(0);
      throw new ShutdownAbortError();
    }

    options.signal.addEventListener("abort", onAbort, { once: true });
  }

  // Build and helper output goes to stderr so stdout carries only the deep link.
  // Resolves false instead of throwing so the widget watcher can keep the last good bundle.
  const run = (input: DevCommandInput): Promise<boolean> => {
    if (stopping) return Promise.resolve(false);

    const spec = normalizeCommand(input, defaultCwd);
    const [exe, ...args] = spec.command;

    return new Promise<boolean>((resolve) => {
      let child: ChildProcess;
      try {
        child = spawn(exe, args, {
          cwd: spec.cwd,
          env: spec.env ? sanitizeEnv(spec.env) : process.env,
          stdio: ["ignore", 2, 2],
        });
      } catch (error) {
        logDev(`command failed to start (${exe}): ${errorMessage(error)}`);
        resolve(false);

        return;
      }

      activeChildren.add(child);
      let settled = false;
      const done = (ok: boolean) => {
        if (settled) return;

        settled = true;
        activeChildren.delete(child);
        resolve(ok);
      };

      child.once("error", (error) => {
        if (!stopping) logDev(`command failed (${exe}): ${error.message}`);
        done(false);
      });
      child.once("exit", (code) => done(code === 0));
    });
  };

  const checkStopping = () => {
    if (stopping) throw new ShutdownAbortError();
  };

  try {
    for (const build of options.builds ?? []) {
      checkStopping();
      const ok = await run(build);
      checkStopping();
      if (!ok) {
        const cmd = Array.isArray(build) ? build : (build as DevCommand).command;
        throw new Error(`build failed: ${cmd.join(" ")}`);
      }
    }

    checkStopping();
    const hostPromise = startDevHost({
      issuer: options.issuer,
      subject: options.subject,
      scopes: options.scopes,
      ...(options.scenarios !== undefined && { scenarios: options.scenarios }),
      ...(options.port !== undefined && { port: options.port }),
      ...(options.requestTimeoutMs !== undefined && { requestTimeoutMs: options.requestTimeoutMs }),
    }).then((started) => {
      if (stopping) void started.close();

      return started;
    });
    const host = await raceShutdown(hostPromise);
    defer(() => host.close());
    checkStopping();

    const serverCtx: DevServerContext = {
      defer,
      run,
      log: logDev,
      jwksUrl: host.jwksUrl,
      hostUrl: host.url,
    };
    const serverConfig =
      typeof options.server === "function"
        ? await raceShutdown(Promise.resolve(options.server(serverCtx)))
        : options.server;
    checkStopping();

    const [bin, ...serverArgs] = serverConfig.command;
    const serverEnv = sanitizeEnv({
      MCP_DEV_JWKS_URL: host.jwksUrl,
      ...serverConfig.env,
    });
    const child = spawn(bin, serverArgs, {
      cwd: serverConfig.cwd ?? defaultCwd,
      env: serverEnv,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const stdoutLines = createInterface({ input: child.stdout! });
    const stderrLines = createInterface({ input: child.stderr! });

    defer(async () => {
      await stopChild(child, stopTimeoutMs);
      stdoutLines.close();
      stderrLines.close();
    });

    const parseAddress = serverConfig.parseAddress;
    const mcpUrl = await new Promise<string>((resolve, reject) => {
      let settled = false;
      const settle = (fn: () => void) => {
        if (settled) return;

        settled = true;
        clearTimeout(timer);
        if (options.signal) options.signal.removeEventListener("abort", abortReady);
        fn();
      };
      const abortReady = () => settle(() => reject(new ShutdownAbortError()));
      const timer = setTimeout(
        () =>
          settle(() =>
            reject(new Error(`server did not report its address within ${readyTimeoutMs / 1000}s`)),
          ),
        readyTimeoutMs,
      );

      if (options.signal) options.signal.addEventListener("abort", abortReady, { once: true });

      stdoutLines.on("line", (line) => {
        if (settled) {
          console.error(`server: ${line}`);

          return;
        }

        if (parseAddress) {
          console.error(`server: ${line}`);
          const parsed = parseAddress(line, "stdout");
          if (parsed) settle(() => resolve(parsed));

          return;
        }

        const address = line.trim().split(/\s+/).at(-1);
        if (!address) {
          settle(() => reject(new Error("server printed an empty first stdout line")));

          return;
        }

        settle(() => resolve(address));
      });

      stderrLines.on("line", (line) => {
        console.error(`server: ${line}`);
        if (settled || !parseAddress) return;

        const parsed = parseAddress(line, "stderr");
        if (parsed) settle(() => resolve(parsed));
      });

      child.once("error", (error) => settle(() => reject(error)));
      child.once("exit", (code, signal) =>
        settle(() =>
          reject(new Error(`server exited (${signal ?? code ?? "unknown"}) before it was ready`)),
        ),
      );
    });

    // Guard against the server exiting while afterStart or host.connect runs, or later while open.
    child.once("exit", (code, signal) => {
      if (stopping) return;

      logDev(`server exited (${signal ?? code ?? "unknown"})`);
      // A terminal Ctrl-C reaches the connector too; treat either exit 0 or SIGINT/SIGHUP as clean.
      void shutdown(code === 0 || signal === "SIGINT" || signal === "SIGHUP" ? 0 : 1);
    });

    checkStopping();
    if (options.afterStart) {
      await raceShutdown(Promise.resolve(options.afterStart({ ...serverCtx, mcpUrl })));
      checkStopping();
    }

    await raceShutdown(host.connect(mcpUrl));
    checkStopping();

    if (options.widget) {
      const widget = options.widget;
      const debounceMs = widget.debounceMs ?? DEFAULT_WIDGET_DEBOUNCE_MS;
      let timer: ReturnType<typeof setTimeout> | undefined;
      let pending = Promise.resolve();
      const watcher = watch(resolvePath(defaultCwd, widget.dir), { recursive: true }, () => {
        if (stopping) return;

        clearTimeout(timer);
        timer = setTimeout(() => {
          pending = pending.then(async () => {
            if (stopping) return;

            if (await run(widget.build)) {
              if (stopping) return;

              host.reload();
              logDev("widget rebuilt; the card reloaded the last result");
            } else if (!stopping) {
              logDev("widget build failed; the card keeps the last good bundle");
            }
          });
        }, debounceMs);
      });

      watcher.on("error", (error) => {
        if (stopping) return;

        logDev(`widget watcher error: ${error.message}`);
        void shutdown(1);
      });

      defer(async () => {
        clearTimeout(timer);
        watcher.close();
        await stopActiveChildren();
        await pending;
      });
    }

    const link = new URL(host.url);
    for (const [key, value] of Object.entries(options.query ?? {})) {
      link.searchParams.set(key, value);
    }

    logDev(`server ${mcpUrl}`);

    return {
      url: link.href,
      mcpUrl,
      jwksUrl: host.jwksUrl,
      host,
      exited,
      stop: (exitCode = 0) => shutdown(exitCode),
    };
  } catch (error) {
    if (stopping || error instanceof ShutdownAbortError) {
      const code = await shutdown(error instanceof ShutdownAbortError ? error.exitCode : 0);

      if (lateCleanups.length > 0) await Promise.all(lateCleanups);
      throw new ShutdownAbortError(code);
    }

    await shutdown(1);
    if (lateCleanups.length > 0) await Promise.all(lateCleanups);
    throw error;
  }
}

/**
 * CLI entrypoint for connector `scripts/dev.ts` scripts. Installs SIGINT/SIGTERM/SIGHUP handlers,
 * runs the dev stack, prints only the deep link URL on stdout, opens the browser unless
 * `options.open` is `false`, and exits cleanly after shutting everything down in reverse order.
 */
export async function runDev(options: Omit<DevRunnerOptions, "signal">): Promise<never> {
  const controller = new AbortController();
  const onSignal = () => controller.abort();
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;

  for (const signal of signals) process.on(signal, onSignal);

  let exitCode = 0;
  try {
    const runner = await startDevRunner({ ...options, signal: controller.signal });

    console.log(runner.url);
    if (options.open !== false) openBrowser(runner.url);
    exitCode = await runner.exited;
  } catch (error) {
    if (error instanceof ShutdownAbortError) {
      exitCode = error.exitCode;
    } else {
      console.error(`dev: ${errorMessage(error)}`);
      exitCode = 1;
    }
  } finally {
    for (const signal of signals) process.off(signal, onSignal);
  }

  process.exit(exitCode);
}
