import assert from "node:assert/strict";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import type { GatewayConfig } from "../src/config.js";
import { createDefaultResources, McpGatewayServer } from "../src/protocol/mcpServer.js";
import { ApprovalGate } from "../src/security/approval.js";
import { AuditLogger } from "../src/security/audit.js";
import { PolicyEngine } from "../src/security/policy.js";
import { SlidingWindowRateLimiter } from "../src/security/rateLimiter.js";
import { createDefaultTools } from "../src/tools/index.js";
import { createHttpGatewayServer, type HttpGatewayHandle } from "../src/transports/http.js";

const PROJECT_ROOT = path.resolve(import.meta.dirname, "../..");

function buildTestConfig(overrides: Partial<GatewayConfig> = {}): GatewayConfig {
  return {
    transport: "http",
    host: "127.0.0.1",
    port: 0,
    defaultProfile: "readonly",
    readonlyToken: "test-ro-token",
    adminToken: "test-admin-token",
    operatorSecret: "test-operator-secret",
    allowedOrigins: ["http://localhost:3333"],
    workspaceRoot: PROJECT_ROOT,
    rateLimitMax: 20,
    rateLimitWindowMs: 60_000,
    approvalTtlMs: 300_000,
    maxBodyBytes: 65_536,
    allowUnauthenticatedReadonly: false,
    ...overrides,
  };
}

describe("HTTP Streamable MCP Gateway integration", () => {
  let handle: HttpGatewayHandle;
  let baseUrl = "";
  const auditLines: string[] = [];

  before(async () => {
    const config = buildTestConfig();
    const audit = new AuditLogger((line) => auditLines.push(line));
    const policy = new PolicyEngine({
      readonlyToken: config.readonlyToken,
      adminToken: config.adminToken,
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
    const mcpServer = new McpGatewayServer({ tools, resources, policy, rateLimiter, audit });
    serverRef = mcpServer;

    handle = createHttpGatewayServer({
      server: mcpServer,
      policy,
      approvalGate,
      audit,
      config,
    });

    const bound = await handle.start();
    baseUrl = `http://${bound.host}:${bound.port}`;
  });

  after(async () => {
    await handle.stop();
  });

  it("serves /health without auth and blocks unauthenticated or invalid-origin /mcp calls", async () => {
    const health = await fetch(`${baseUrl}/health`);
    assert.equal(health.status, 200);
    const healthJson = (await health.json()) as { status: string; service: string };
    assert.equal(healthJson.status, "ok");
    assert.equal(healthJson.service, "mcp-enterprise-gateway");

    const noAuth = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(noAuth.status, 401);

    const badOrigin = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        Origin: "https://evil.example",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(badOrigin.status, 403);
  });

  it("enforces readonly RBAC isolation, reads runbook, blocks .env, and exposes resources", async () => {
    const initRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        Origin: "http://localhost:3333",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    });
    assert.equal(initRes.status, 200);
    const sessionId = initRes.headers.get("mcp-session-id");
    assert.ok(sessionId);

    const notifRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
    });
    assert.equal(notifRes.status, 202);

    const listRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string }> } };
    const names = listJson.result.tools.map((t) => t.name);
    assert.equal(names.includes("system_health"), true);
    assert.equal(names.includes("deploy_preview_release"), false);

    // Calling admin tool as readonly MUST fail with -32003 Forbidden
    const deniedRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "deploy_preview_release", arguments: { service: "api-gateway", version: "1.0.0" } },
      }),
    });
    const deniedJson = (await deniedRes.json()) as { error: { code: number } };
    assert.equal(deniedJson.error.code, -32003);

    // Read safe runbook
    const docRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "workspace_read_doc", arguments: { path: "docs/sample-runbook.md" } },
      }),
    });
    const docJson = (await docRes.json()) as { result: { content: Array<{ text: string }>; isError?: boolean } };
    assert.notEqual(docJson.result.isError, true);
    assert.match(docJson.result.content[0]?.text ?? "", /Operations Runbook/);

    // Attempt reading .env
    const envRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "workspace_read_doc", arguments: { path: ".env" } },
      }),
    });
    const envJson = (await envRes.json()) as { result: { isError?: boolean } };
    assert.equal(envJson.result.isError, true);

    // Resources list & read
    const resList = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 6, method: "resources/read", params: { uri: "gateway://policy/summary" } }),
    });
    const resJson = (await resList.json()) as { result: { contents: Array<{ text: string }> } };
    assert.match(resJson.result.contents[0]?.text ?? "", /rateLimitMax/);

    // Close session cleanly and verify reuse returns 404
    const delRes = await fetch(`${baseUrl}/mcp`, {
      method: "DELETE",
      headers: {
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
    });
    assert.equal(delRes.status, 204);

    const closedRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-ro-token",
        "Mcp-Session-Id": sessionId,
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "ping" }),
    });
    assert.equal(closedRes.status, 404);
  });

  it("enforces full SHA-256 human approval gate lifecycle for admin deploy_preview_release", async () => {
    // 1. Dry run succeeds immediately
    const dryRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-admin-token",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: {
          name: "deploy_preview_release",
          arguments: { service: "api-gateway", version: "1.4.2", dryRun: true },
        },
      }),
    });
    const dryJson = (await dryRes.json()) as { result: { content: Array<{ text: string }> } };
    assert.match(dryJson.result.content[0]?.text ?? "", /DRY_RUN_PREVIEW/);

    // 2. Request live deploy -> APPROVAL_REQUIRED
    const reqRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-admin-token",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: {
          name: "deploy_preview_release",
          arguments: { service: "api-gateway", version: "1.4.2" },
        },
      }),
    });
    const reqJson = (await reqRes.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
    assert.equal(reqJson.result.isError, true);
    const gateInfo = JSON.parse(reqJson.result.content[0]?.text ?? "{}") as {
      status: string;
      approvalId: string;
      challengeCode: string;
    };
    assert.equal(gateInfo.status, "APPROVAL_REQUIRED");

    // 3. Operator approval with invalid secret rejected (403)
    const badOp = await fetch(`${baseUrl}/approvals/${gateInfo.approvalId}/approve`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Operator-Secret": "wrong-op-secret",
      },
      body: JSON.stringify({ challengeCode: gateInfo.challengeCode, approvedBy: "lead" }),
    });
    assert.equal(badOp.status, 403);

    // 4. Valid operator approval succeeds (200)
    const okOp = await fetch(`${baseUrl}/approvals/${gateInfo.approvalId}/approve`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Operator-Secret": "test-operator-secret",
      },
      body: JSON.stringify({ challengeCode: gateInfo.challengeCode, approvedBy: "platform-lead" }),
    });
    assert.equal(okOp.status, 200);

    // 5. Tampered version with valid approvalId rejected (PAYLOAD_HASH_MISMATCH)
    const tamperedRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-admin-token",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 12,
        method: "tools/call",
        params: {
          name: "deploy_preview_release",
          arguments: { service: "api-gateway", version: "9.9.9", approvalId: gateInfo.approvalId },
        },
      }),
    });
    const tamperedJson = (await tamperedRes.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
    assert.equal(tamperedJson.result.isError, true);
    assert.match(tamperedJson.result.content[0]?.text ?? "", /PAYLOAD_HASH_MISMATCH/);

    // 6. Exact approved payload succeeds (DEPLOYED)
    const execRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-admin-token",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 13,
        method: "tools/call",
        params: {
          name: "deploy_preview_release",
          arguments: { service: "api-gateway", version: "1.4.2", approvalId: gateInfo.approvalId },
        },
      }),
    });
    const execJson = (await execRes.json()) as { result: { content: Array<{ text: string }>; isError?: boolean } };
    assert.notEqual(execJson.result.isError, true);
    assert.match(execJson.result.content[0]?.text ?? "", /DEPLOYED/);

    // 7. Replay with same approvalId rejected (ALREADY_CONSUMED)
    const replayRes = await fetch(`${baseUrl}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer test-admin-token",
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 14,
        method: "tools/call",
        params: {
          name: "deploy_preview_release",
          arguments: { service: "api-gateway", version: "1.4.2", approvalId: gateInfo.approvalId },
        },
      }),
    });
    const replayJson = (await replayRes.json()) as { result: { content: Array<{ text: string }>; isError: boolean } };
    assert.equal(replayJson.result.isError, true);
    assert.match(replayJson.result.content[0]?.text ?? "", /ALREADY_CONSUMED/);

    // 8. Metrics endpoint requires auth and reports approval counts
    const noAuthMetrics = await fetch(`${baseUrl}/metrics`);
    assert.equal(noAuthMetrics.status, 401);

    const metricsRes = await fetch(`${baseUrl}/metrics`, {
      headers: { Authorization: "Bearer test-admin-token" },
    });
    assert.equal(metricsRes.status, 200);
    const metricsJson = (await metricsRes.json()) as { approvalsRequested: number; approvalsConsumed: number };
    assert.equal(metricsJson.approvalsRequested, 1);
    assert.equal(metricsJson.approvalsConsumed, 1);
  });

  it("enforces HTTP sliding-window rate limits with JSON-RPC -32029", async () => {
    const config = buildTestConfig({ rateLimitMax: 2 });
    const audit = new AuditLogger(() => {});
    const policy = new PolicyEngine({
      readonlyToken: config.readonlyToken,
      adminToken: config.adminToken,
    });
    const rateLimiter = new SlidingWindowRateLimiter(config.rateLimitMax, config.rateLimitWindowMs);
    const approvalGate = new ApprovalGate(config.approvalTtlMs);
    const tools = createDefaultTools({ workspaceRoot: config.workspaceRoot, approvalGate });
    const mcpServer = new McpGatewayServer({ tools, policy, rateLimiter, audit });
    const rlHandle = createHttpGatewayServer({ server: mcpServer, policy, approvalGate, audit, config });
    const bound = await rlHandle.start();

    try {
      const rlUrl = `http://${bound.host}:${bound.port}/mcp`;
      for (let i = 1; i <= 2; i++) {
        const res = await fetch(rlUrl, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: "Bearer test-ro-token",
          },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: i,
            method: "tools/call",
            params: { name: "system_health", arguments: {} },
          }),
        });
        const body = (await res.json()) as { error?: { code: number } };
        assert.equal(body.error, undefined);
      }

      const third = await fetch(rlUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer test-ro-token",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "system_health", arguments: {} },
        }),
      });
      const thirdBody = (await third.json()) as { error: { code: number } };
      assert.equal(thirdBody.error.code, -32029);
    } finally {
      await rlHandle.stop();
    }
  });
});
