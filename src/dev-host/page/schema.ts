// JSON Schema helpers for the tool form. Kept free of DOM access so tests can import it.

export interface JsonSchema {
  $ref?: string;
  $defs?: Record<string, JsonSchema>;
  definitions?: Record<string, JsonSchema>;
  anyOf?: JsonSchema[];
  oneOf?: JsonSchema[];
  nullable?: boolean;
  type?: string | string[];
  properties?: Record<string, JsonSchema>;
  required?: string[];
  enum?: unknown[];
  description?: string;
  title?: string;
  default?: unknown;
  minimum?: number;
  maximum?: number;
}

const LOCAL_REF = /^#\/(\$defs|definitions)\/([^/]+)$/;

/**
 * Flattens a property into one form field: follows local `#/$defs/…` and `#/definitions/…`
 * references within the tool's own schema, and reads `anyOf`/`oneOf` `[X, {type: "null"}]` or
 * `type: [T, "null"]` as a nullable X. Returns undefined for anything a single field cannot
 * express (remote, missing or cyclic references, real unions); the caller falls back to JSON.
 */
export function flattenProperty(
  root: JsonSchema,
  schema: JsonSchema,
  seen: ReadonlySet<string> = new Set(),
): JsonSchema | undefined {
  if (schema.$ref !== undefined) {
    const { $ref, ...siblings } = schema;
    const match = LOCAL_REF.exec($ref);
    if (!match || seen.has($ref)) return undefined;

    const name = decodeURIComponent(match[2]!).replaceAll("~1", "/").replaceAll("~0", "~");
    const target = (match[1] === "$defs" ? root.$defs : root.definitions)?.[name];
    const resolved = target && flattenProperty(root, target, new Set([...seen, $ref]));

    return resolved && { ...resolved, ...siblings };
  }

  const union = schema.anyOf ?? schema.oneOf;
  if (union) {
    const siblings = { ...schema };
    delete siblings.anyOf;
    delete siblings.oneOf;
    const options = union.filter((option) => option.type !== "null");
    const resolved = options.length === 1 ? flattenProperty(root, options[0]!, seen) : undefined;

    return (
      resolved && {
        ...resolved,
        ...siblings,
        nullable: options.length < union.length || resolved.nullable,
      }
    );
  }

  return Array.isArray(schema.type) && schema.type.includes("null")
    ? { ...schema, nullable: true }
    : schema;
}
