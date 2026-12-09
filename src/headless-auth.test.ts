import assert from "node:assert/strict";
import { lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, it } from "node:test";
import { writeOAuthBundle } from "./headless-auth.js";
import type { HeadlessOAuthBundle } from "./headless-auth.js";

function sampleBundle(accessToken: string): HeadlessOAuthBundle {
  return {
    resource: "https://example.test/mcp",
    metadata: {
      issuer: "https://example.test/",
      authorization_endpoint: "https://example.test/authorize",
      token_endpoint: "https://example.test/token",
      registration_endpoint: "https://example.test/register",
    },
    client: { client_id: "client-1" },
    tokens: {
      access_token: accessToken,
      refresh_token: "refresh-1",
      token_type: "Bearer",
      expires_in: 3600,
    },
    minted_at: "2026-12-09T00:00:00.000Z",
  };
}

describe("writeOAuthBundle", () => {
  it("writes and overwrites bundles atomically with 0o600 permissions and rejects symlinks", async () => {
    const dir = mkdtempSync(join(tmpdir(), "mcp-kit-headless-"));

    try {
      const target = join(dir, "nested", "bundle.json");
      await writeOAuthBundle(target, sampleBundle("tok-1"));

      const stat = lstatSync(target);
      const first = JSON.parse(readFileSync(target, "utf8")) as HeadlessOAuthBundle;

      assert.equal(stat.mode & 0o777, 0o600);
      assert.equal(first.tokens.access_token, "tok-1");

      await writeOAuthBundle(target, sampleBundle("tok-2"));

      const second = JSON.parse(readFileSync(target, "utf8")) as HeadlessOAuthBundle;

      assert.equal(second.tokens.access_token, "tok-2");

      // Symlink destination must be rejected so credentials cannot be redirected.
      const linkPath = join(dir, "link.json");
      symlinkSync(target, linkPath);

      await assert.rejects(
        () => writeOAuthBundle(linkPath, sampleBundle("tok-3")),
        /not a regular file/,
      );

      // Directory destination must also be rejected.
      const subDir = join(dir, "existing-dir");
      mkdirSync(subDir);

      await assert.rejects(
        () => writeOAuthBundle(subDir, sampleBundle("tok-4")),
        /not a regular file/,
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
