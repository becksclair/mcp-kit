import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";

type Schema = Record<string, unknown> | { safeParse(input: unknown): { success: boolean } };
export interface SkillTool {
  name: string;
  inputSchema?: Schema;
  outputFields?: readonly string[];
  requiredScopes?: readonly string[];
  destructive?: boolean;
  requiresConfirmation?: boolean;
}
export interface SkillValidationOptions {
  skills: Readonly<Record<string, string>>;
  tools: readonly SkillTool[];
  oauth?: { baseScopes?: readonly string[]; defaultScopes?: readonly string[] };
  allowedIdentifierTokens?: readonly string[];
  forbiddenPatterns?: readonly RegExp[];
}

const privatePatterns = [
  /vesper|heliasar\.com|localhost|127\.0\.0\.1|\[::1\]|Bearer\s/i,
  /\/(?:home|srv|Volumes|Users|etc|var\/lib)\//i,
  /-----BEGIN [^\n]*PRIVATE KEY-----/,
];
const SNAKE_TOOL_PATTERN = /^[a-z][a-z0-9]*(?:_[a-z0-9]+)+$/;
const CONFIRMATION_GUIDANCE =
  /\b(?:(?:ask|get|obtain|require|wait\s+for|explicit)\b[^.\n]{0,40}\b(?:confirmation|approval)|(?:confirm|approve)\b[^.,;\n]{0,40}\b(?:with\s+(?:the\s+)?user|before\s+(?:execut|send|delet|replac|mov|mutat|call|run|apply|proceed|writ)|prior\s+to|then\s+execut)|preview\b[^.,;\n]{0,40}\b(?:before\s+(?:execut|send|delet|replac|mov|mutat|call|run|apply|proceed|writ)|confirm\s+with\s+(?:the\s+)?user))/i;

function validateInput(schema: Schema, value: unknown, label: string) {
  if (typeof schema.safeParse === "function") {
    assert(schema.safeParse(value).success, `${label}: invalid arguments`);

    return;
  }

  const spec = schema as Record<string, unknown>;
  if (Object.hasOwn(spec, "const")) {
    assert(isDeepStrictEqual(value, spec.const), `${label}: expected constant value`);
  }
  if (Array.isArray(spec.enum)) {
    assert(
      spec.enum.some((entry) => isDeepStrictEqual(entry, value)),
      `${label}: value not in allowed enum`,
    );
  }
  const type = Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
  if (spec.type) {
    const types = Array.isArray(spec.type) ? spec.type : [spec.type];

    assert(
      types.includes(type) || (types.includes("integer") && Number.isInteger(value)),
      `${label}: expected ${spec.type}`,
    );
  }
  if (Array.isArray(value) && spec.items) {
    for (const item of value) validateInput(spec.items as Schema, item, label + "[]");
  }
  if (type !== "object") return;

  const properties = (spec.properties ?? {}) as Record<string, Schema>;
  for (const key of (spec.required ?? []) as string[])
    assert(Object.hasOwn(value as object, key), `${label}: missing ${key}`);
  for (const [key, item] of Object.entries(value as object)) {
    if (Object.hasOwn(properties, key)) validateInput(properties[key]!, item, label + "." + key);
    else assert(spec.additionalProperties !== false, `${label}: unexpected property ${key}`);
  }
}

function parseJsonExample(raw: string, label: string): unknown {
  try {
    return JSON.parse(raw);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new assert.AssertionError({ message: `${label}: invalid JSON example (${detail})` });
  }
}

export function validateSkillContracts(options: SkillValidationOptions): void {
  const tools = new Map(options.tools.map((tool) => [tool.name, tool]));
  const allowed = new Set(options.allowedIdentifierTokens);
  for (const tool of tools.values()) {
    for (const scope of tool.requiredScopes ?? []) {
      assert(
        options.oauth?.defaultScopes?.includes(scope),
        `${tool.name}: missing default scope ${scope}`,
      );

      if (options.oauth?.baseScopes && !tool.destructive && !tool.requiresConfirmation)
        assert(
          options.oauth.baseScopes.includes(scope),
          `${tool.name}: missing base scope ${scope}`,
        );
    }
  }
  for (const [path, text] of Object.entries(options.skills)) {
    for (const pattern of options.forbiddenPatterns ?? privatePatterns) {
      assert(!new RegExp(pattern).test(text), `${path}: forbidden private data (${pattern})`);
    }
    const used = new Set<SkillTool>();
    function reference(name: string) {
      const tool = tools.get(name);

      assert(tool, `${path}: unknown tool ${name}`);

      used.add(tool);
      return tool;
    }
    function example(name: string, args: unknown) {
      const tool = reference(name);

      assert(
        args && typeof args === "object" && !Array.isArray(args),
        `${path}: expected arguments object for ${name}`,
      );

      if (tool.inputSchema) validateInput(tool.inputSchema, args, path + ": " + name);
    }
    function checkSnakeOrKnown(code: string) {
      for (const [name] of code.matchAll(/\b[a-zA-Z][\w-]*\b/g)) {
        if (tools.has(name)) {
          reference(name);
        } else if (!allowed.has(name) && SNAKE_TOOL_PATTERN.test(name)) {
          reference(name);
        }
      }
    }
    const prose = text.replace(
      /^[ \t]*`{3}([^\n]*)\n([\s\S]*?)^[ \t]*`{3}[ \t]*\r?$/gm,
      (_block, language: string, body: string, index: number) => {
        if (language.trim().toLowerCase() === "json") {
          const parsed = parseJsonExample(body, `${path}: fenced json block`) as Record<
            string,
            unknown
          >;
          if (typeof parsed?.tool === "string") {
            example(parsed.tool, Object.hasOwn(parsed, "arguments") ? parsed.arguments : {});
          } else {
            const line = text.slice(0, index).trimEnd().split("\n").at(-1)?.trim() ?? "";
            const commentMatch = /^<!--\s*(?:tool:\s*)?([a-zA-Z][\w-]*)\s*-->$/.exec(line);
            const headingMatch = /^#+\s+([a-zA-Z][\w-]*)[:\s]*$/.exec(line);
            const backtickMatch = /`([a-zA-Z][\w-]*)`[:\s]*$/.exec(line);
            const bareMatch = /^([a-zA-Z][\w-]*)[:\s]*$/.exec(line);
            const candidate =
              commentMatch?.[1] ?? headingMatch?.[1] ?? backtickMatch?.[1] ?? bareMatch?.[1];
            if (
              candidate &&
              (tools.has(candidate) ||
                (!allowed.has(candidate) && SNAKE_TOOL_PATTERN.test(candidate)))
            ) {
              example(candidate, parsed);
            }
          }
        } else {
          for (const line of body.split("\n")) {
            for (const [, name] of line.matchAll(/["']?\btool["']?\s*:\s*["']([\w-]+)["']/g)) {
              reference(name!);
            }
            const stripped = line.replace(/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/g, "");
            checkSnakeOrKnown(stripped);
          }
        }
        return "\n";
      },
    );
    for (const [, code] of prose.matchAll(/`([^`\n]+)`/g)) {
      const trimmed = code!.trim();
      const callMatch = /^([a-zA-Z][\w-]*)\s*\(([\s\S]*)\)$/.exec(trimmed);
      if (callMatch) {
        const [, callee, rawArgs] = callMatch;
        if (tools.has(callee!) || (!allowed.has(callee!) && SNAKE_TOOL_PATTERN.test(callee!))) {
          const inner = rawArgs!.trim();
          if (inner.startsWith("{") && inner.endsWith("}")) {
            example(callee!, parseJsonExample(inner, `${path}: ${callee}`));
          } else {
            reference(callee!);
          }
        }
        continue;
      }

      if (!trimmed.includes(".")) checkSnakeOrKnown(trimmed);
    }
    const plainProse = prose.replace(/`[^`\n]+`/g, " ");
    for (const [, name, json] of plainProse.matchAll(
      /(?<![A-Za-z0-9_$.])([a-zA-Z][\w-]*)\s*\(\s*(\{(?:[^"]|"(?:[^"\\]|\\.)*")*?\})\s*\)/g,
    )) {
      example(name!, parseJsonExample(json!, `${path}: ${name}`));
    }
    for (const [name] of plainProse.matchAll(
      /(?<![A-Za-z0-9_$.])[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g,
    )) {
      const tool = tools.get(name);
      if (tool) used.add(tool);
    }
    for (const [, field] of text.matchAll(/\bstructuredContent\.([\w-]+(?:\.[\w-]+)*)/g)) {
      assert(
        [...used].some((tool) => tool.outputFields?.includes(field!)),
        `${path}: unknown output field ${field}`,
      );
    }
    for (const tool of used) {
      if (tool.destructive || tool.requiresConfirmation) {
        assert(
          CONFIRMATION_GUIDANCE.test(text),
          `${path}: document confirmation before executing ${tool.name}`,
        );
      }
    }
  }
}
