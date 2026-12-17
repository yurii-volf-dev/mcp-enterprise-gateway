import type { ToolDefinition } from "../protocol/types.js";
import { runAllowlistedCommand } from "../security/sandbox.js";

export function createGitStatusSafeTool(workspaceRoot: string): ToolDefinition {
  return {
    name: "git_status_safe",
    description: "Executes an allowlisted, shell-free `git status --short --branch` inside the workspace root.",
    requiredProfile: "readonly",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    handler: async () => {
      try {
        const result = await runAllowlistedCommand("git", ["status", "--short", "--branch"], {
          cwd: workspaceRoot,
          timeoutMs: 5_000,
          maxBufferBytes: 65_536,
        });
        const lines = result.stdout
          .split(/\r?\n/)
          .map((line) => line.trimEnd())
          .filter((line) => line.length > 0);
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                branchLine: lines[0] ?? "",
                changedFiles: lines.slice(1),
                clean: lines.length <= 1,
              }),
            },
          ],
        };
      } catch (err) {
        const message = err instanceof Error ? err.message : "Git status failed";
        return {
          isError: true,
          content: [{ type: "text", text: JSON.stringify({ error: message }) }],
        };
      }
    },
  };
}
