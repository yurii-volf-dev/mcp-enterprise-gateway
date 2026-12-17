import type { ToolDefinition } from "../protocol/types.js";
import type { ApprovalGate } from "../security/approval.js";
import { TELEMETRY_SERVICES } from "./serviceMetrics.js";

export interface DeployRecord {
  service: string;
  version: string;
  approvalId: string;
  approvedBy: string;
  deployedAt: string;
}

export interface DeployPreviewCallbacks {
  onApprovalRequested?: (() => void) | undefined;
  onApprovalConsumed?: (() => void) | undefined;
}

export function createDeployPreviewTool(
  approvalGate: ApprovalGate,
  callbacks: DeployPreviewCallbacks = {},
): ToolDefinition {
  const deployments: DeployRecord[] = [];

  return {
    name: "deploy_preview_release",
    description:
      "Admin-only staging deployment tool. Supports safe dryRun previews; live execution requires a SHA-256 payload-bound human approval.",
    requiredProfile: "admin",
    requiresApproval: true,
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Target service to deploy to staging preview.",
          enum: TELEMETRY_SERVICES,
        },
        version: {
          type: "string",
          description: "Semantic version string (e.g. v1.4.2 or 1.4.2-rc.1).",
          pattern: "^v?\\d+\\.\\d+\\.\\d+(-[a-z0-9.]+)?$",
          minLength: 5,
          maxLength: 40,
        },
        dryRun: {
          type: "boolean",
          description: "If true, returns a non-mutating deployment preview without requiring approval.",
        },
        approvalId: {
          type: "string",
          description: "Approved single-use approval ID bound to the exact service and version payload.",
          minLength: 8,
          maxLength: 80,
        },
      },
      required: ["service", "version"],
      additionalProperties: false,
    },
    handler: async (args, ctx) => {
      const service = String(args["service"]);
      const version = String(args["version"]);
      const dryRun = args["dryRun"] === true;
      const approvalId = typeof args["approvalId"] === "string" ? args["approvalId"] : undefined;

      if (dryRun) {
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({
                status: "DRY_RUN_PREVIEW",
                service,
                version,
                payloadHash: approvalGate.canonicalHash("deploy_preview_release", { service, version }),
                note: "No state changed. Re-run without dryRun to request operator approval.",
              }),
            },
          ],
        };
      }

      if (approvalId === undefined) {
        const pending = approvalGate.requestApproval(ctx.principal.id, "deploy_preview_release", {
          service,
          version,
        });
        callbacks.onApprovalRequested?.();
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                status: "APPROVAL_REQUIRED",
                approvalId: pending.approvalId,
                challengeCode: pending.challengeCode,
                payloadHash: pending.payloadHash,
                expiresAt: new Date(pending.expiresAt).toISOString(),
                message:
                  "Human operator approval required before executing deploy_preview_release. Approve via POST /approvals/:id/approve with X-Operator-Secret and re-invoke with the returned approvalId and identical arguments.",
              }),
            },
          ],
        };
      }

      const consumed = approvalGate.consumeApproval(approvalId, "deploy_preview_release", {
        service,
        version,
      });
      if (!consumed.ok) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: JSON.stringify({
                status: "APPROVAL_REJECTED",
                code: consumed.code,
                message: consumed.message,
              }),
            },
          ],
        };
      }

      callbacks.onApprovalConsumed?.();
      const record: DeployRecord = {
        service,
        version,
        approvalId: consumed.record.approvalId,
        approvedBy: consumed.record.approvedBy ?? "operator",
        deployedAt: new Date().toISOString(),
      };
      deployments.push(record);

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              status: "DEPLOYED",
              deployment: record,
              totalDeployments: deployments.length,
            }),
          },
        ],
      };
    },
  };
}
