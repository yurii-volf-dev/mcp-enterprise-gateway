import type { ToolDefinition } from "../protocol/types.js";
import type { ApprovalGate } from "../security/approval.js";
import { createDeployPreviewTool, type DeployPreviewCallbacks } from "./deployPreview.js";
import { createGitStatusSafeTool } from "./gitStatusSafe.js";
import { createServiceMetricsTool } from "./serviceMetrics.js";
import { createSystemHealthTool } from "./systemHealth.js";
import { createWorkspaceReadDocTool } from "./workspaceReadDoc.js";

export interface DefaultToolsOptions {
  workspaceRoot: string;
  approvalGate: ApprovalGate;
  deployCallbacks?: DeployPreviewCallbacks | undefined;
}

export function createDefaultTools(options: DefaultToolsOptions): ToolDefinition[] {
  return [
    createSystemHealthTool(options.approvalGate),
    createWorkspaceReadDocTool(options.workspaceRoot),
    createGitStatusSafeTool(options.workspaceRoot),
    createServiceMetricsTool(),
    createDeployPreviewTool(options.approvalGate, options.deployCallbacks),
  ];
}
