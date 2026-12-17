import crypto from "node:crypto";
import http from "node:http";
import type { GatewayConfig } from "../config.js";
import type { McpGatewayServer } from "../protocol/mcpServer.js";
import { JsonRpcErrorCode } from "../protocol/types.js";
import type { ApprovalGate } from "../security/approval.js";
import type { AuditLogger } from "../security/audit.js";
import type { PolicyEngine } from "../security/policy.js";

export interface HttpTransportOptions {
  server: McpGatewayServer;
  policy: PolicyEngine;
  approvalGate: ApprovalGate;
  audit: AuditLogger;
  config: GatewayConfig;
}

export interface HttpGatewayHandle {
  httpServer: http.Server;
  start: () => Promise<{ host: string; port: number }>;
  stop: () => Promise<void>;
}

class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeds maximum size of ${maxBytes} bytes`);
  }
}

async function readBody(req: http.IncomingMessage, maxBytes: number): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new PayloadTooLargeError(maxBytes);
    }
    chunks.push(buf);
  }

  return Buffer.concat(chunks).toString("utf8");
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(payload);
}

function headerFirst(val: string | string[] | undefined): string | undefined {
  if (Array.isArray(val)) {
    return val[0];
  }
  return val;
}

/**
 * Creates a Streamable HTTP MCP server with Origin checking, Bearer RBAC,
 * Mcp-Session-Id lifecycle, operator approval endpoint, and health/metrics probes.
 */
export function createHttpGatewayServer(options: HttpTransportOptions): HttpGatewayHandle {
  const { server, policy, approvalGate, audit, config } = options;
  const sessions = new Map<string, { principalId: string; createdAt: number }>();

  const isAllowedOrigin = (originHeader: string | undefined): boolean => {
    if (originHeader === undefined || originHeader.trim() === "") {
      return true;
    }
    return config.allowedOrigins.includes(originHeader.trim());
  };

  const httpServer = http.createServer(async (req, res) => {
    const method = req.method ?? "GET";
    const reqUrl = new URL(req.url ?? "/", `http://${req.headers.host ?? "127.0.0.1"}`);
    const pathname = reqUrl.pathname;

    if (method === "GET" && pathname === "/health") {
      sendJson(res, 200, {
        status: "ok",
        service: "mcp-enterprise-gateway",
        pendingApprovals: approvalGate.countPending(),
        uptimeSeconds: Math.round(process.uptime()),
      });
      return;
    }

    if (method === "GET" && pathname === "/metrics") {
      const principal = policy.authenticateBearer(headerFirst(req.headers.authorization));
      if (principal === null) {
        sendJson(res, 401, { error: "Unauthorized" });
        return;
      }
      sendJson(res, 200, server.getMetrics());
      return;
    }

    const approveMatch = /^\/approvals\/([^/]+)\/approve$/.exec(pathname);
    if (method === "POST" && approveMatch !== null && approveMatch[1] !== undefined) {
      const approvalId = decodeURIComponent(approveMatch[1]);
      const operatorSecret = headerFirst(req.headers["x-operator-secret"]) ?? "";

      let rawBody: string;
      try {
        rawBody = await readBody(req, config.maxBodyBytes);
      } catch (err) {
        if (err instanceof PayloadTooLargeError) {
          sendJson(res, 413, { error: err.message });
          return;
        }
        sendJson(res, 400, { error: "Failed to read request body" });
        return;
      }

      let parsed: Record<string, unknown>;
      try {
        const val = JSON.parse(rawBody) as unknown;
        if (typeof val !== "object" || val === null || Array.isArray(val)) {
          throw new Error("Expected JSON object");
        }
        parsed = val as Record<string, unknown>;
      } catch {
        sendJson(res, 400, { error: "Invalid JSON body" });
        return;
      }

      const challengeCode = typeof parsed["challengeCode"] === "string" ? parsed["challengeCode"] : "";
      const approvedBy = typeof parsed["approvedBy"] === "string" && parsed["approvedBy"].trim() !== ""
        ? parsed["approvedBy"].trim()
        : "operator";

      const result = approvalGate.approve(
        approvalId,
        challengeCode,
        operatorSecret,
        config.operatorSecret,
        approvedBy,
      );

      if (!result.ok) {
        audit.log({
          event: "approval.operator_decision",
          principalId: approvedBy,
          outcome: "denied",
          details: { approvalId, code: result.code },
        });
        const statusMap: Record<typeof result.code, number> = {
          INVALID_SECRET: 403,
          INVALID_CHALLENGE: 403,
          NOT_FOUND: 404,
          EXPIRED: 410,
          INVALID_STATE: 409,
        };
        sendJson(res, statusMap[result.code], { error: result.message, code: result.code });
        return;
      }

      audit.log({
        event: "approval.operator_decision",
        principalId: approvedBy,
        tool: result.record.toolName,
        outcome: "approved",
        details: { approvalId, payloadHash: result.record.payloadHash },
      });

      sendJson(res, 200, {
        status: "approved",
        approvalId: result.record.approvalId,
        toolName: result.record.toolName,
        payloadHash: result.record.payloadHash,
        approvedBy: result.record.approvedBy,
        expiresAt: new Date(result.record.expiresAt).toISOString(),
      });
      return;
    }

    if (pathname === "/mcp") {
      if (!isAllowedOrigin(headerFirst(req.headers.origin))) {
        sendJson(res, 403, { error: "Forbidden origin" });
        return;
      }

      const principal = policy.authenticateBearer(headerFirst(req.headers.authorization));
      if (principal === null) {
        sendJson(res, 401, { error: "Unauthorized" });
        return;
      }

      const incomingSessionId = headerFirst(req.headers["mcp-session-id"]);

      if (method === "DELETE") {
        if (incomingSessionId === undefined || !sessions.has(incomingSessionId)) {
          sendJson(res, 404, { error: "Session not found" });
          return;
        }
        sessions.delete(incomingSessionId);
        res.writeHead(204, {
          "X-Content-Type-Options": "nosniff",
          "Cache-Control": "no-store",
        });
        res.end();
        return;
      }

      if (method === "POST") {
        if (incomingSessionId !== undefined && !sessions.has(incomingSessionId)) {
          sendJson(res, 404, { error: "Unknown or closed Mcp-Session-Id" });
          return;
        }

        let rawBody: string;
        try {
          rawBody = await readBody(req, config.maxBodyBytes);
        } catch (err) {
          if (err instanceof PayloadTooLargeError) {
            sendJson(res, 413, { error: err.message });
            return;
          }
          sendJson(res, 400, { error: "Failed to read request body" });
          return;
        }

        let parsed: unknown;
        try {
          parsed = JSON.parse(rawBody);
        } catch {
          sendJson(res, 400, {
            jsonrpc: "2.0",
            id: null,
            error: { code: JsonRpcErrorCode.ParseError, message: "Parse error" },
          });
          return;
        }

        let activeSessionId = incomingSessionId;
        if (
          activeSessionId === undefined &&
          typeof parsed === "object" &&
          parsed !== null &&
          (parsed as Record<string, unknown>)["method"] === "initialize"
        ) {
          activeSessionId = crypto.randomUUID();
          sessions.set(activeSessionId, {
            principalId: principal.id,
            createdAt: Date.now(),
          });
        }

        const extraHeaders: Record<string, string> =
          activeSessionId !== undefined ? { "Mcp-Session-Id": activeSessionId } : {};

        const response = await server.handleMessage(parsed, principal);
        if (response === null) {
          res.writeHead(202, {
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
            ...extraHeaders,
          });
          res.end();
          return;
        }

        sendJson(res, 200, response, extraHeaders);
        return;
      }

      sendJson(res, 405, { error: `Method ${method} not allowed on /mcp` });
      return;
    }

    sendJson(res, 404, { error: "Not found" });
  });

  return {
    httpServer,
    start: () =>
      new Promise((resolve, reject) => {
        httpServer.once("error", reject);
        httpServer.listen(config.port, config.host, () => {
          httpServer.off("error", reject);
          const addr = httpServer.address();
          if (addr === null || typeof addr === "string") {
            resolve({ host: config.host, port: config.port });
          } else {
            resolve({ host: addr.address, port: addr.port });
          }
        });
      }),
    stop: () =>
      new Promise((resolve, reject) => {
        httpServer.close((err) => {
          if (err) {
            reject(err);
          } else {
            resolve();
          }
        });
      }),
  };
}
