import { loadConfig } from "./config.js";
import { createDefaultResources, McpGatewayServer } from "./protocol/mcpServer.js";
import { ApprovalGate } from "./security/approval.js";
import { AuditLogger } from "./security/audit.js";
import { PolicyEngine } from "./security/policy.js";
import { SlidingWindowRateLimiter } from "./security/rateLimiter.js";
import { createDefaultTools } from "./tools/index.js";
import { createHttpGatewayServer } from "./transports/http.js";
import { startStdioTransport } from "./transports/stdio.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const audit = new AuditLogger();
  const policy = new PolicyEngine({
    readonlyToken: config.readonlyToken,
    adminToken: config.adminToken,
    allowUnauthenticatedReadonly: config.allowUnauthenticatedReadonly,
  });
  const rateLimiter = new SlidingWindowRateLimiter(config.rateLimitMax, config.rateLimitWindowMs);
  const approvalGate = new ApprovalGate(config.approvalTtlMs);

  let serverRef: McpGatewayServer | undefined;

  const tools = createDefaultTools({
    workspaceRoot: config.workspaceRoot,
    approvalGate,
    deployCallbacks: {
      onApprovalRequested: () => serverRef?.recordApprovalRequested(),
      onApprovalConsumed: () => serverRef?.recordApprovalConsumed(),
    },
  });

  const resources = createDefaultResources(config, tools);
  const mcpServer = new McpGatewayServer({
    tools,
    resources,
    policy,
    rateLimiter,
    audit,
  });
  serverRef = mcpServer;

  if (config.transport === "stdio") {
    const handle = startStdioTransport({
      server: mcpServer,
      profile: config.defaultProfile,
    });
    const shutdown = (): void => {
      handle.close();
    };
    process.once("SIGINT", shutdown);
    process.once("SIGTERM", shutdown);
    await handle.closed;
    return;
  }

  const httpGateway = createHttpGatewayServer({
    server: mcpServer,
    policy,
    approvalGate,
    audit,
    config,
  });

  const bound = await httpGateway.start();
  process.stderr.write(
    `[mcp-enterprise-gateway] Streamable HTTP listening on http://${bound.host}:${bound.port}/mcp (profile defaults: readonly/admin Bearer tokens)\n`,
  );

  const shutdown = async (): Promise<void> => {
    await httpGateway.stop();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
}

void main().catch((err) => {
  process.stderr.write(`[mcp-enterprise-gateway] Fatal error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exit(1);
});
