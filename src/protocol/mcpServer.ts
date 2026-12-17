import fs from "node:fs/promises";
import path from "node:path";
import type { GatewayConfig } from "../config.js";
import type { AuditLogger } from "../security/audit.js";
import type { PolicyEngine } from "../security/policy.js";
import type { SlidingWindowRateLimiter } from "../security/rateLimiter.js";
import {
  JsonRpcErrorCode,
  type JsonRpcId,
  type JsonRpcResponse,
  type Principal,
  type ResourceDefinition,
  type ToolDefinition,
} from "./types.js";
import { validateToolInput } from "./validator.js";

export interface GatewayMetrics {
  requestsTotal: number;
  toolCallsTotal: number;
  deniedTotal: number;
  rateLimitedTotal: number;
  approvalsRequested: number;
  approvalsConsumed: number;
}

export interface McpGatewayServerOptions {
  tools: readonly ToolDefinition[];
  resources?: readonly ResourceDefinition[] | undefined;
  policy: PolicyEngine;
  rateLimiter: SlidingWindowRateLimiter;
  audit: AuditLogger;
  serverName?: string | undefined;
  serverVersion?: string | undefined;
}

function isPlainObject(val: unknown): val is Record<string, unknown> {
  return typeof val === "object" && val !== null && !Array.isArray(val);
}

function errorResponse(id: JsonRpcId, code: number, message: string, data?: unknown): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    error: {
      code,
      message,
      ...(data !== undefined ? { data } : {}),
    },
  };
}

function okResponse(id: JsonRpcId, result: unknown): JsonRpcResponse {
  return {
    jsonrpc: "2.0",
    id,
    result,
  };
}

export function createDefaultResources(config: GatewayConfig, tools: readonly ToolDefinition[]): ResourceDefinition[] {
  return [
    {
      uri: "gateway://docs/sample-runbook",
      name: "Gateway Operations Runbook",
      description: "Operational security policies and incident response guide.",
      mimeType: "text/markdown",
      read: async () => {
        const docPath = path.join(config.workspaceRoot, "docs", "sample-runbook.md");
        return fs.readFile(docPath, "utf8");
      },
    },
    {
      uri: "gateway://policy/summary",
      name: "Active Gateway Security Policy Summary",
      description: "Non-sensitive summary of active profiles, limits, and registered tools.",
      mimeType: "application/json",
      read: async () =>
        JSON.stringify(
          {
            defaultProfile: config.defaultProfile,
            rateLimitMax: config.rateLimitMax,
            rateLimitWindowMs: config.rateLimitWindowMs,
            approvalTtlMs: config.approvalTtlMs,
            tools: tools.map((t) => ({
              name: t.name,
              requiredProfile: t.requiredProfile,
              requiresApproval: t.requiresApproval === true,
            })),
          },
          null,
          2,
        ),
    },
  ];
}

/**
 * Core MCP JSON-RPC 2.0 router enforcing RBAC profiles, sliding-window rate limits,
 * strict input schema validation, and structured redacted audit logging.
 */
export class McpGatewayServer {
  private readonly tools = new Map<string, ToolDefinition>();
  private readonly resources = new Map<string, ResourceDefinition>();
  private readonly policy: PolicyEngine;
  private readonly rateLimiter: SlidingWindowRateLimiter;
  private readonly audit: AuditLogger;
  private readonly serverName: string;
  private readonly serverVersion: string;
  private readonly metrics: GatewayMetrics = {
    requestsTotal: 0,
    toolCallsTotal: 0,
    deniedTotal: 0,
    rateLimitedTotal: 0,
    approvalsRequested: 0,
    approvalsConsumed: 0,
  };

  constructor(options: McpGatewayServerOptions) {
    for (const tool of options.tools) {
      this.tools.set(tool.name, tool);
    }
    for (const res of options.resources ?? []) {
      this.resources.set(res.uri, res);
    }
    this.policy = options.policy;
    this.rateLimiter = options.rateLimiter;
    this.audit = options.audit;
    this.serverName = options.serverName ?? "mcp-enterprise-gateway";
    this.serverVersion = options.serverVersion ?? "1.0.0";
  }

  recordApprovalRequested(): void {
    this.metrics.approvalsRequested++;
  }

  recordApprovalConsumed(): void {
    this.metrics.approvalsConsumed++;
  }

  getMetrics(): GatewayMetrics {
    return { ...this.metrics };
  }

  async handleMessage(raw: unknown, principal: Principal): Promise<JsonRpcResponse | null> {
    this.metrics.requestsTotal++;

    if (!isPlainObject(raw) || raw["jsonrpc"] !== "2.0" || typeof raw["method"] !== "string") {
      const fallbackId = isPlainObject(raw) && (typeof raw["id"] === "string" || typeof raw["id"] === "number")
        ? raw["id"]
        : null;
      return errorResponse(fallbackId, JsonRpcErrorCode.InvalidRequest, "Invalid JSON-RPC 2.0 request");
    }

    const method = raw["method"];
    const hasId = "id" in raw && raw["id"] !== undefined;
    const id: JsonRpcId = hasId && (typeof raw["id"] === "string" || typeof raw["id"] === "number" || raw["id"] === null)
      ? raw["id"]
      : null;

    // Notifications (no id) must not produce a JSON-RPC response.
    if (!hasId) {
      if (method === "notifications/initialized") {
        this.audit.log({
          event: "mcp.initialized",
          principalId: principal.id,
          profile: principal.profile,
          outcome: "allowed",
        });
      }
      return null;
    }

    const params = isPlainObject(raw["params"]) ? raw["params"] : {};

    switch (method) {
      case "initialize": {
        return okResponse(id, {
          protocolVersion: "2025-03-26",
          capabilities: {
            tools: { listChanged: false },
            resources: { listChanged: false },
          },
          serverInfo: {
            name: this.serverName,
            version: this.serverVersion,
          },
        });
      }

      case "ping": {
        return okResponse(id, {});
      }

      case "tools/list": {
        const visibleTools = Array.from(this.tools.values())
          .filter((tool) => this.policy.canAccessTool(principal, tool))
          .map((tool) => ({
            name: tool.name,
            description: tool.description,
            inputSchema: tool.inputSchema,
          }));
        return okResponse(id, { tools: visibleTools });
      }

      case "tools/call": {
        return this.handleToolCall(id, params, principal);
      }

      case "resources/list": {
        const list = Array.from(this.resources.values()).map((r) => ({
          uri: r.uri,
          name: r.name,
          description: r.description,
          mimeType: r.mimeType,
        }));
        return okResponse(id, { resources: list });
      }

      case "resources/read": {
        const uri = typeof params["uri"] === "string" ? params["uri"] : "";
        const resource = this.resources.get(uri);
        if (resource === undefined) {
          return errorResponse(id, JsonRpcErrorCode.InvalidParams, `Unknown resource URI: "${uri}"`);
        }
        try {
          const text = await resource.read();
          return okResponse(id, {
            contents: [{ uri: resource.uri, mimeType: resource.mimeType, text }],
          });
        } catch (err) {
          const message = err instanceof Error ? err.message : "Failed to read resource";
          return errorResponse(id, JsonRpcErrorCode.InternalError, message);
        }
      }

      default:
        return errorResponse(id, JsonRpcErrorCode.MethodNotFound, `Method not found: "${method}"`);
    }
  }

  private async handleToolCall(
    id: JsonRpcId,
    params: Record<string, unknown>,
    principal: Principal,
  ): Promise<JsonRpcResponse> {
    this.metrics.toolCallsTotal++;

    const toolName = params["name"];
    if (typeof toolName !== "string" || toolName.trim() === "") {
      return errorResponse(id, JsonRpcErrorCode.InvalidParams, "Missing required string parameter \"name\"");
    }

    const tool = this.tools.get(toolName);
    if (tool === undefined) {
      return errorResponse(id, JsonRpcErrorCode.MethodNotFound, `Unknown tool: "${toolName}"`);
    }

    if (!this.policy.canAccessTool(principal, tool)) {
      this.metrics.deniedTotal++;
      this.audit.log({
        event: "tool.call",
        principalId: principal.id,
        profile: principal.profile,
        tool: tool.name,
        outcome: "denied",
        details: { requiredProfile: tool.requiredProfile },
      });
      return errorResponse(
        id,
        JsonRpcErrorCode.Forbidden,
        `Profile "${principal.profile}" is not authorized to invoke "${tool.name}" (requires "${tool.requiredProfile}")`,
      );
    }

    const rlKey = `${principal.id}:${tool.name}`;
    const decision = this.rateLimiter.check(rlKey);
    if (!decision.allowed) {
      this.metrics.rateLimitedTotal++;
      this.audit.log({
        event: "tool.call",
        principalId: principal.id,
        profile: principal.profile,
        tool: tool.name,
        outcome: "rate_limited",
        details: { retryAfterMs: decision.retryAfterMs },
      });
      return errorResponse(
        id,
        JsonRpcErrorCode.RateLimited,
        `Rate limit exceeded for tool "${tool.name}"`,
        { retryAfterMs: decision.retryAfterMs },
      );
    }

    const validation = validateToolInput(tool.inputSchema, params["arguments"]);
    if (!validation.ok) {
      this.audit.log({
        event: "tool.call",
        principalId: principal.id,
        profile: principal.profile,
        tool: tool.name,
        outcome: "error",
        details: { validationErrors: validation.errors },
      });
      return errorResponse(id, JsonRpcErrorCode.InvalidParams, "Tool input validation failed", {
        errors: validation.errors,
      });
    }

    try {
      const result = await tool.handler(validation.value, { principal, requestId: id });
      const firstText = result.content[0]?.text ?? "";
      let outcome: "allowed" | "error" | "approval_required" = result.isError ? "error" : "allowed";
      if (firstText.includes('"APPROVAL_REQUIRED"')) {
        outcome = "approval_required";
      }

      this.audit.log({
        event: "tool.call",
        principalId: principal.id,
        profile: principal.profile,
        tool: tool.name,
        outcome,
        details: { arguments: validation.value },
      });

      return okResponse(id, {
        content: result.content,
        ...(result.isError !== undefined ? { isError: result.isError } : {}),
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : "Tool execution failed";
      this.audit.log({
        event: "tool.call",
        principalId: principal.id,
        profile: principal.profile,
        tool: tool.name,
        outcome: "error",
        details: { error: message },
      });
      return errorResponse(id, JsonRpcErrorCode.InternalError, message);
    }
  }
}
