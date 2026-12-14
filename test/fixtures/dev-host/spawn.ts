import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

export interface Fixture {
  mcpUrl: string;
  stop(): void;
}

/** Spawns the synthetic connector the way an integrator spawns theirs: JWKS URL in, MCP URL out. */
export async function startFixture(
  jwksUrl: string,
  env: Record<string, string> = {},
): Promise<Fixture> {
  const child = spawn(process.execPath, [new URL("./server.ts", import.meta.url).pathname], {
    env: { ...process.env, ...env, MCP_DEV_JWKS_URL: jwksUrl },
    stdio: ["ignore", "pipe", "inherit"],
  });
  const lines = createInterface({ input: child.stdout! })[Symbol.asyncIterator]();
  const first = await lines.next();
  if (first.done || !String(first.value).startsWith("http://127.0.0.1:")) {
    child.kill();
    throw new Error(`fixture server did not print its MCP URL (got ${String(first.value)})`);
  }

  return { mcpUrl: String(first.value), stop: () => child.kill() };
}
