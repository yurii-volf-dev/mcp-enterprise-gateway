import type { JsonSchemaProperty, ToolInputSchema } from "./types.js";

export type ValidationResult =
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; errors: string[] };

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function validateProperty(key: string, prop: JsonSchemaProperty, val: unknown): string | null {
  switch (prop.type) {
    case "string": {
      if (typeof val !== "string") {
        return `Property "${key}" must be a string`;
      }
      if (prop.minLength !== undefined && val.length < prop.minLength) {
        return `Property "${key}" length must be >= ${prop.minLength}`;
      }
      if (prop.maxLength !== undefined && val.length > prop.maxLength) {
        return `Property "${key}" length must be <= ${prop.maxLength}`;
      }
      if (prop.pattern !== undefined) {
        const re = new RegExp(prop.pattern);
        if (!re.test(val)) {
          return `Property "${key}" does not match pattern ${prop.pattern}`;
        }
      }
      break;
    }
    case "number":
    case "integer": {
      if (typeof val !== "number" || !Number.isFinite(val)) {
        return `Property "${key}" must be a finite number`;
      }
      if (prop.type === "integer" && !Number.isInteger(val)) {
        return `Property "${key}" must be an integer`;
      }
      if (prop.minimum !== undefined && val < prop.minimum) {
        return `Property "${key}" must be >= ${prop.minimum}`;
      }
      if (prop.maximum !== undefined && val > prop.maximum) {
        return `Property "${key}" must be <= ${prop.maximum}`;
      }
      break;
    }
    case "boolean": {
      if (typeof val !== "boolean") {
        return `Property "${key}" must be a boolean`;
      }
      break;
    }
    case "array": {
      if (!Array.isArray(val)) {
        return `Property "${key}" must be an array`;
      }
      if (prop.items !== undefined) {
        for (let i = 0; i < val.length; i++) {
          const item = val[i];
          if (prop.items.type === "integer") {
            if (typeof item !== "number" || !Number.isInteger(item)) {
              return `Property "${key}[${i}]" must be an integer`;
            }
          } else if (typeof item !== prop.items.type) {
            return `Property "${key}[${i}]" must be of type ${prop.items.type}`;
          }
        }
      }
      break;
    }
  }

  if (prop.enum !== undefined && !prop.enum.includes(val as string | number)) {
    return `Property "${key}" must be one of: ${prop.enum.join(", ")}`;
  }

  return null;
}

/**
 * Validates untrusted MCP tool call arguments against a strict JSON Schema object
 * with `additionalProperties: false` enforcement.
 */
export function validateToolInput(schema: ToolInputSchema, input: unknown): ValidationResult {
  const candidate = input === undefined ? {} : input;
  if (!isPlainObject(candidate)) {
    return { ok: false, errors: ["Arguments must be a JSON object"] };
  }

  const errors: string[] = [];
  const allowedKeys = Object.keys(schema.properties);

  if (schema.additionalProperties === false) {
    for (const key of Object.keys(candidate)) {
      if (!allowedKeys.includes(key)) {
        errors.push(`Unknown property "${key}" is not allowed`);
      }
    }
  }

  for (const reqKey of schema.required ?? []) {
    if (!(reqKey in candidate) || candidate[reqKey] === undefined) {
      errors.push(`Missing required property "${reqKey}"`);
    }
  }

  for (const [key, prop] of Object.entries(schema.properties)) {
    if (key in candidate && candidate[key] !== undefined) {
      const err = validateProperty(key, prop, candidate[key]);
      if (err !== null) {
        errors.push(err);
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return { ok: true, value: { ...candidate } };
}
