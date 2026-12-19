import { describe, expect, test } from "bun:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { packPlugin } from "../src/plugin/index.ts";

function makePluginFixture() {
  const root = mkdtempSync(join(tmpdir(), "mcp-kit-plugin-"));

  mkdirSync(join(root, "assets"), { recursive: true });
  mkdirSync(join(root, "skills/alpha/references"), { recursive: true });
  mkdirSync(join(root, "skills/beta"), { recursive: true });
  mkdirSync(join(root, "vendor"), { recursive: true });
  writeFileSync(
    join(root, "plugin.json"),
    JSON.stringify(
      {
        $schema: "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
        name: "example-mcp",
        version: "0.1.0",
        extensions: {
          "com.openai": {
            interface: {
              shortDescription: "Example tools",
              logo: "./assets/icon.png",
              composerIcon: "./assets/icon.png",
            },
          },
        },
      },
      null,
      2,
    ) + "\n",
  );
  writeFileSync(
    join(root, "mcp.json"),
    JSON.stringify(
      {
        $schema: "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
        mcpServers: {
          example: {
            type: "streamable-http",
            url: "https://example.test/mcp",
            extensions: {
              "com.openai": {
                auth: {
                  type: "oauth",
                  client: { mode: "dcr" },
                  baseScopes: ["example.read"],
                },
              },
            },
          },
        },
      },
      null,
      2,
    ) + "\n",
  );
  writeFileSync(join(root, "assets/icon.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47, 1, 2, 3]));
  writeFileSync(
    join(root, "skills/alpha/SKILL.md"),
    "---\nname: alpha\ndescription: First skill.\n---\n\n# Alpha\n\nUse `ping`.\n",
  );
  writeFileSync(
    join(root, "skills/beta/SKILL.md"),
    "---\nname: beta\ndescription: Second skill.\n---\n\n# Beta\n\nUse `pong`.\n",
  );
  writeFileSync(join(root, "skills/alpha/references/notes.md"), "# Notes\n");
  writeFileSync(join(root, "vendor/NOTICE.txt"), "Third-party notice\n");
  // Unlisted file in the worktree that must never enter the archive.
  writeFileSync(join(root, "SECRET.env"), "DO_NOT_PACK=1\n");

  return root;
}

describe("packPlugin", () => {
  test("optionally checks packed skill contracts before writing", async () => {
    const root = makePluginFixture();
    try {
      writeFileSync(
        join(root, "skills/alpha/SKILL.md"),
        "---\nname: alpha\ndescription: First skill.\n---\n\n# Alpha\n\nUse `ping_service`.\n",
      );
      const options = {
        root,
        serverName: "example",
        expectedUrl: "https://example.test/mcp",
        skills: ["alpha"],
        icon: "assets/icon.png",
        output: "target/plugin.tar.gz",
      };

      await expect(packPlugin({ ...options, skillValidation: { tools: [] } })).rejects.toThrow(
        /unknown tool ping_service/,
      );
      expect(await Bun.file(join(root, options.output)).exists()).toBe(false);

      await packPlugin({ ...options, skillValidation: { tools: [{ name: "ping_service" }] } });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
  test("packs only listed regular files, runs assertions, and optionally writes a stripped-extensions archive", async () => {
    const root = makePluginFixture();

    try {
      let sawSha = "";
      const result = await packPlugin({
        root,
        serverName: "example",
        expectedUrl: "https://example.test/mcp",
        skills: ["alpha", "beta"],
        icon: "assets/icon.png",
        extraFiles: [
          "skills/alpha/references/notes.md",
          { from: "vendor/NOTICE.txt", to: "NOTICE.txt" },
        ],
        output: "target/example.tar.gz",
        strippedExtensionsOutput: "target/example-stripped.tar.gz",
        assert(ctx) {
          assert.equal(ctx.manifest.name, "example-mcp");
          assert.match(ctx.text("skills/alpha/SKILL.md"), /ping/);

          sawSha = ctx.sha256("assets/icon.png");
        },
      });

      expect(result.outputs).toEqual(["target/example.tar.gz", "target/example-stripped.tar.gz"]);
      expect(sawSha).toMatch(/^[0-9a-f]{64}$/);

      const primaryEntries = await new Bun.Archive(
        await Bun.file(join(root, "target/example.tar.gz")).bytes(),
      ).files();

      expect([...primaryEntries.keys()].toSorted()).toEqual([
        "NOTICE.txt",
        "assets/icon.png",
        "mcp.json",
        "plugin.json",
        "skills/alpha/SKILL.md",
        "skills/alpha/references/notes.md",
        "skills/beta/SKILL.md",
      ]);
      expect(primaryEntries.has("SECRET.env")).toBe(false);

      const strippedEntries = await new Bun.Archive(
        await Bun.file(join(root, "target/example-stripped.tar.gz")).bytes(),
      ).files();

      expect([...strippedEntries.keys()].toSorted()).toEqual([...primaryEntries.keys()].toSorted());

      const strippedMcp = JSON.parse(
        Buffer.from(await strippedEntries.get("mcp.json")!.bytes()).toString("utf8"),
      );

      expect(strippedMcp).toEqual({
        $schema: "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
        mcpServers: {
          example: {
            type: "streamable-http",
            url: "https://example.test/mcp",
          },
        },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("rejects symlinks for listed files", async () => {
    const root = makePluginFixture();

    try {
      rmSync(join(root, "assets/icon.png"));
      symlinkSync(join(root, "SECRET.env"), join(root, "assets/icon.png"));

      await expect(
        packPlugin({
          root,
          serverName: "example",
          expectedUrl: "https://example.test/mcp",
          skills: ["alpha", "beta"],
          icon: "assets/icon.png",
          output: "target/example.tar.gz",
        }),
      ).rejects.toThrow(/regular file/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  test("validates schema rules, skill frontmatter, and custom assertions", async () => {
    const root = makePluginFixture();

    try {
      await expect(
        packPlugin({
          root,
          serverName: "example",
          expectedUrl: "https://wrong.test/mcp",
          skills: ["alpha", "beta"],
          icon: "assets/icon.png",
          output: "target/example.tar.gz",
        }),
      ).rejects.toThrow();

      writeFileSync(
        join(root, "skills/beta/SKILL.md"),
        "---\nname: wrong-name\ndescription: Mismatch.\n---\n\nBody\n",
      );

      await expect(
        packPlugin({
          root,
          serverName: "example",
          expectedUrl: "https://example.test/mcp",
          skills: ["alpha", "beta"],
          icon: "assets/icon.png",
          output: "target/example.tar.gz",
        }),
      ).rejects.toThrow(/wrong-name|beta/);

      writeFileSync(
        join(root, "skills/beta/SKILL.md"),
        "---\nname: beta\ndescription: Fixed.\n---\n\nBody\n",
      );

      await expect(
        packPlugin({
          root,
          serverName: "example",
          expectedUrl: "https://example.test/mcp",
          skills: ["alpha", "beta"],
          icon: "assets/icon.png",
          output: "target/example.tar.gz",
          assert() {
            throw new Error("custom check failed");
          },
        }),
      ).rejects.toThrow(/custom check failed/);

      // Rejects shortDescription longer than 30 characters.
      writeFileSync(
        join(root, "alt-plugin.json"),
        JSON.stringify({
          $schema: "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json",
          name: "example-mcp",
          extensions: {
            "com.openai": {
              interface: {
                shortDescription: "This description is far too long for the 30-char limit",
                logo: "./assets/icon.png",
                composerIcon: "./assets/icon.png",
              },
            },
          },
        }),
      );

      await expect(
        packPlugin({
          root,
          manifest: "alt-plugin.json",
          serverName: "example",
          expectedUrl: "https://example.test/mcp",
          skills: ["alpha", "beta"],
          icon: "assets/icon.png",
          output: "target/example.tar.gz",
        }),
      ).rejects.toThrow(/30 characters/);

      // Rejects non-oauth auth type.
      writeFileSync(
        join(root, "alt-mcp.json"),
        JSON.stringify({
          $schema: "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
          mcpServers: {
            example: {
              type: "streamable-http",
              url: "https://example.test/mcp",
              extensions: { "com.openai": { auth: { type: "none" } } },
            },
          },
        }),
      );

      await expect(
        packPlugin({
          root,
          mcpConfig: "alt-mcp.json",
          serverName: "example",
          expectedUrl: "https://example.test/mcp",
          skills: ["alpha", "beta"],
          icon: "assets/icon.png",
          output: "target/example.tar.gz",
        }),
      ).rejects.toThrow(/oauth/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
