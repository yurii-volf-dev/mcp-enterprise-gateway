import type { ToolDefinition } from "../protocol/types.js";
import type { ApprovalGate } from "../security/approval.js";

export function createSystemHealthTool(approvalGate: ApprovalGate): ToolDefinition {
  return {
    name: "system_health",
    description: "Returns runtime health, memory usage, active security profile, and pending approvals count.",
    requiredProfile: "readonly",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    handler: async (_args, ctx) => {
      const mem = process.memoryUsage();
      const payload = {
        status: "ok",
        nodeVersion: process.version,
        uptimeSeconds: Math.round(process.uptime()),
        rssMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
        activeProfile: ctx.principal.profile,
        principalId: ctx.principal.id,
        pendingApprovals: approvalGate.countPending(),
      };
      return {
        content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
      };
    },
  };
}
