import fs from "node:fs/promises";
import type { ToolDefinition } from "../protocol/types.js";
import { resolveSafeWorkspacePath } from "../security/sandbox.js";

export function createWorkspaceReadDocTool(workspaceRoot: string): ToolDefinition {
  return {
    name: "workspace_read_doc",
    description: "Reads a UTF-8 file inside the sandboxed workspace root, blocking traversal, symlinks outside root, and secret files.",
    requiredProfile: "readonly",
    inputSchema: {
      type: "object",
      properties: {
        path: {
          type: "string",
          description: "Relative path inside the workspace root (e.g., docs/sample-runbook.md).",
          minLength: 1,
          maxLength: 260,
        },
        maxBytes: {
          type: "integer",
          description: "Maximum bytes to return (default 8192, max 32768).",
          minimum: 64,
          maximum: 32768,
        },
      },
      required: ["path"],
      additionalProperties: false,
    },
    handler: async (args) => {
      const relPath = String(args["path"]);
      const maxBytes = typeof args["maxBytes"] === "number" ? args["maxBytes"] : 8192;

      try {
        const resolved = await resolveSafeWorkspacePath(workspaceRoot, relPath);
        const stat = await fs.stat(resolved);
        if (!stat.isFile()) {
          return {
            isError: true,
            content: [{ type: "text", text: JSON.stringify({ error: "Target path is not a regular file" }) }],
          };
        }
        const buf = await fs.readFile(resolved);
        const truncated = buf.byteLength > maxBytes;
        const content = buf.subarray(0, maxBytes).toString("utf8");
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                path: relPath,
                bytesTotal: buf.byteLength,
                truncated,
                content,
              }),
            },
          ],
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : "Failed to read workspace document";
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ error: message }) }],
        };
      }
    },
  };
}
