import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { ToolInputSchema } from "../src/protocol/types.js";
import { validateToolInput } from "../src/protocol/validator.js";

const SAMPLE_SCHEMA: ToolInputSchema = {
  type: "object",
  properties: {
    service: {
      type: "string",
      enum: ["api-gateway", "worker-queue"],
    },
    version: {
      type: "string",
      pattern: "^v?\\d+\\.\\d+\\.\\d+$",
      minLength: 5,
      maxLength: 20,
    },
    replicas: {
      type: "integer",
      minimum: 1,
      maximum: 10,
    },
    dryRun: {
      type: "boolean",
    },
    tags: {
      type: "array",
      items: { type: "string" },
    },
  },
  required: ["service", "version"],
  additionalProperties: false,
};

describe("validateToolInput", () => {
  it("accepts a valid payload with optional fields", () => {
    const res = validateToolInput(SAMPLE_SCHEMA, {
      service: "api-gateway",
      version: "1.2.3",
      replicas: 3,
      dryRun: true,
      tags: ["canary", "eu"],
    });
    assert.equal(res.ok, true);
    if (res.ok) {
      assert.equal(res.value["service"], "api-gateway");
      assert.equal(res.value["replicas"], 3);
    }
  });

  it("rejects missing required fields", () => {
    const res = validateToolInput(SAMPLE_SCHEMA, { service: "api-gateway" });
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.match(res.errors[0] ?? "", /Missing required property "version"/);
    }
  });

  it("rejects unknown properties when additionalProperties is false", () => {
    const res = validateToolInput(SAMPLE_SCHEMA, {
      service: "api-gateway",
      version: "1.2.3",
      shellCmd: "rm -rf /",
    });
    assert.equal(res.ok, false);
    if (!res.ok) {
      assert.match(res.errors[0] ?? "", /Unknown property "shellCmd"/);
    }
  });

  it("enforces enum, integer bounds, regex pattern, and typed arrays", () => {
    const badEnum = validateToolInput(SAMPLE_SCHEMA, {
      service: "unknown-svc",
      version: "1.2.3",
    });
    assert.equal(badEnum.ok, false);

    const badFloat = validateToolInput(SAMPLE_SCHEMA, {
      service: "worker-queue",
      version: "1.2.3",
      replicas: 2.5,
    });
    assert.equal(badFloat.ok, false);

    const badBounds = validateToolInput(SAMPLE_SCHEMA, {
      service: "worker-queue",
      version: "1.2.3",
      replicas: 99,
    });
    assert.equal(badBounds.ok, false);

    const badVersion = validateToolInput(SAMPLE_SCHEMA, {
      service: "worker-queue",
      version: "latest",
    });
    assert.equal(badVersion.ok, false);

    const badArrayItem = validateToolInput(SAMPLE_SCHEMA, {
      service: "worker-queue",
      version: "1.2.3",
      tags: ["ok", 42],
    });
    assert.equal(badArrayItem.ok, false);
  });

  it("rejects non-object arguments", () => {
    const res = validateToolInput(SAMPLE_SCHEMA, ["not", "an", "object"]);
    assert.equal(res.ok, false);
  });
});
