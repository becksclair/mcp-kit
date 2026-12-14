// Interactive run: `bun test/fixtures/dev-host/dev.ts`, then open the printed URL.
import { startDevHost } from "../../../src/dev-host/index.ts";
import { startFixture } from "./spawn.ts";

const host = await startDevHost({
  issuer: "https://issuer.example.test",
  subject: "dev-user",
  scopes: ["read", "write"],
  scenarios: [
    { id: "counter", label: "Counter", tool: "show_counter", args: { step: 2, label: "fancy" } },
    {
      id: "canned",
      label: "Canned result",
      uri: "ui://counter/widget.html",
      result: { structuredContent: { count: 42, label: "plain", loud: false } },
    },
    {
      id: "csp-probe",
      label: "CSP probe",
      uri: "ui://counter/widget.html",
      result: { structuredContent: { count: 1, probeCsp: true } },
    },
  ],
});
const fixture = await startFixture(host.jwksUrl);
await host.connect(fixture.mcpUrl);
console.log(`dev host: ${host.url}`);
process.on("SIGINT", async () => {
  fixture.stop();
  await host.close();
  process.exit(0);
});
