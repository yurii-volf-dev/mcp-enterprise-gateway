# MCP Enterprise Gateway

[![CI](https://img.shields.io/badge/CI-GitHub%20Actions-2088FF?logo=githubactions&logoColor=white)](.github/workflows/ci.yml)
[![Node.js](https://img.shields.io/badge/Node.js-24%20ESM-339933?logo=nodedotjs&logoColor=white)](package.json)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8%20Strict-3178C6?logo=typescript&logoColor=white)](tsconfig.json)
[![Runtime Deps](https://img.shields.io/badge/Runtime%20Dependencies-0-0F766E)](package.json)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **zero-runtime-dependency Model Context Protocol (MCP) gateway** built in strict TypeScript for Node.js v24. Designed as a security-first control plane sitting between AI agents (Claude Code, Cursor, VS Code Copilot, autonomous services) and sensitive internal tools over **both `stdio` and Streamable HTTP (`2025-03-26`)**.

---

## Architecture

```mermaid
flowchart LR
    C1["AI CLI / IDE<br/>(stdio NDJSON)"] --> T1["Stdio Transport"]
    C2["Remote Agent / Web<br/>(Streamable HTTP)"] --> T2["HTTP Transport<br/>Origin + Bearer + Session"]
    T1 --> S["McpGatewayServer<br/>JSON-RPC 2.0 Router"]
    T2 --> S
    S --> P["PolicyEngine<br/>RBAC (readonly / admin)"]
    P --> R["SlidingWindowRateLimiter<br/>per principal + tool"]
    R --> V["Strict Schema Validator<br/>additionalProperties: false"]
    V --> G{"High-Risk Tool?"}
    G -->|No| X["Sandboxed Tools<br/>realpath guard + shell-free execFile"]
    G -->|Yes| A["ApprovalGate<br/>SHA-256 Payload Hash + Challenge Code"]
    A -->|Operator Approved| X
    X --> L["AuditLogger (stderr)<br/>Recursive Secret Redaction"]
```

---

## Security Threat Model & Controls

| Threat | Control Implemented | Source |
|---|---|---|
| **Over-privileged agent sees or invokes admin tools** | Least-privilege profile isolation (`readonly` vs `admin`) filters both `tools/list` discovery and `tools/call` execution, using SHA-256 constant-time token comparison (`crypto.timingSafeEqual`). | [`src/security/policy.ts`](src/security/policy.ts) |
| **Prompt-injected payload tampering after human sign-off** | `ApprovalGate` binds every approval to the exact canonical sorted-key **SHA-256 payload digest** (`toolName` + `args`) and a random 6-char challenge code. Mutating even 1 character triggers `PAYLOAD_HASH_MISMATCH`. | [`src/security/approval.ts`](src/security/approval.ts) |
| **Approval replay attacks** | Approved IDs are single-use (`pending` -> `approved` -> `consumed`) with a 5-minute TTL; a second call is rejected with `ALREADY_CONSUMED`. | [`src/security/approval.ts`](src/security/approval.ts) |
| **Path traversal, secret reads, and symlink escapes** | `resolveSafeWorkspacePath` rejects null bytes, `..`, absolute paths, `.env`/`*.key`/`*.pem`/`*secret*`/`*credential*` patterns, and checks `fs.realpath()` stays inside `workspaceRoot`. | [`src/security/sandbox.ts`](src/security/sandbox.ts) |
| **Command injection via tool arguments** | `runAllowlistedCommand` uses shell-free `child_process.execFile`, an explicit binary + subcommand allowlist, and blocks dangerous git flags (`-c`, `--git-dir`, `--work-tree`, `--exec-path`, `--upload-pack`). | [`src/security/sandbox.ts`](src/security/sandbox.ts) |
| **DNS rebinding / oversized HTTP bodies / session leaks** | Streamable HTTP checks `Origin` allowlists, enforces a 64 KB body limit (`413`), tracks `Mcp-Session-Id` (`DELETE /mcp`), and returns `X-Content-Type-Options: nosniff`. | [`src/transports/http.ts`](src/transports/http.ts) |
| **Credential leakage in logs & stdout corruption** | `AuditLogger` emits structured JSON strictly to `stderr` (keeping `stdio` `stdout` pure JSON-RPC) and recursively redacts `token`, `secret`, `password`, `authorization`, `challengeCode`, Bearer strings, and emails. | [`src/security/audit.ts`](src/security/audit.ts) |
| **Unbounded loops / runaway agent calls** | `SlidingWindowRateLimiter` throttles per `${principalId}:${toolName}` and returns JSON-RPC `-32029` with `retryAfterMs`. | [`src/security/rateLimiter.ts`](src/security/rateLimiter.ts) |
| **Schema smuggling / extra unexpected fields** | Zero-dependency validator enforces `required`, enums, bounds, regex patterns, and `additionalProperties: false`. | [`src/protocol/validator.ts`](src/protocol/validator.ts) |

---

## Quickstart

### Local Development (Zero Runtime Dependencies)

```bash
npm install
npm run typecheck
npm test
```

### Run via Streamable HTTP

```bash
cp .env.example .env
npm run start:http
# Health check: curl http://127.0.0.1:3333/health
```

### Run via `stdio` (Local IDE / CLI)

```bash
npm run start:stdio
# Or admin profile for local operator workflows:
node dist/src/index.js --transport stdio --profile admin
```

### Run Hardened Docker Container

```bash
docker compose up --build
```

---

## MCP Client Configuration (`mcp_config.json`)

Add to Claude Code, Cursor, or VS Code MCP client configuration:

```json
{
  "mcpServers": {
    "enterprise-gateway": {
      "command": "node",
      "args": [
        "/absolute/path/to/mcp-enterprise-gateway/dist/src/index.js",
        "--transport",
        "stdio",
        "--profile",
        "readonly",
        "--workspace-root",
        "/absolute/path/to/mcp-enterprise-gateway"
      ]
    }
  }
}
```

---

## Human Approval Gate Walkthrough (`curl`)

1. **Initialize MCP session (Admin Bearer token):**
   ```bash
   curl -i -X POST http://127.0.0.1:3333/mcp \
     -H "Authorization: Bearer demo-admin-token-change-me" \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
   ```
   Save the returned `Mcp-Session-Id` header.

2. **Preview safely (`dryRun: true`) — no approval needed:**
   ```bash
   curl -s -X POST http://127.0.0.1:3333/mcp \
     -H "Authorization: Bearer demo-admin-token-change-me" \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"deploy_preview_release","arguments":{"service":"api-gateway","version":"1.4.2","dryRun":true}}}'
   ```

3. **Request live staging deploy — returns `APPROVAL_REQUIRED` + `approvalId` + `challengeCode` + `payloadHash`:**
   ```bash
   curl -s -X POST http://127.0.0.1:3333/mcp \
     -H "Authorization: Bearer demo-admin-token-change-me" \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"deploy_preview_release","arguments":{"service":"api-gateway","version":"1.4.2"}}}'
   ```

4. **Human operator approves out-of-band using `X-Operator-Secret`:**
   ```bash
   curl -s -X POST http://127.0.0.1:3333/approvals/<APPROVAL_ID>/approve \
     -H "X-Operator-Secret: demo-operator-secret-change-me" \
     -H "Content-Type: application/json" \
     -d '{"challengeCode":"<CHALLENGE_CODE>","approvedBy":"platform-lead"}'
   ```

5. **Execute with `approvalId` and identical payload (`service` + `version`):**
   ```bash
   curl -s -X POST http://127.0.0.1:3333/mcp \
     -H "Authorization: Bearer demo-admin-token-change-me" \
     -H "Content-Type: application/json" \
     -d '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"deploy_preview_release","arguments":{"service":"api-gateway","version":"1.4.2","approvalId":"<APPROVAL_ID>"}}}'
   ```
   *(If `version` is altered to `1.4.3` or `approvalId` is reused a second time, the gateway rejects execution.)*

---

## Architectural Trade-Offs & Production Extension Points

- **Zero runtime dependencies vs. SDK coupling:** Implementing JSON-RPC 2.0, schema validation, and Streamable HTTP directly on Node.js v24 stdlib eliminates supply-chain surface area and makes every security boundary immediately auditable.
- **In-memory state vs. horizontal scaling:** `SlidingWindowRateLimiter`, `ApprovalGate`, and HTTP `sessions` run in memory so the repository starts with zero external services (`npm test` runs in <1s). In a multi-replica cluster, each maps cleanly behind an interface to **Redis** (sliding window + sessions) and **PostgreSQL** (durable approval audit ledger).
- **Static Bearer tokens vs. OIDC/JWT:** `PolicyEngine.authenticateBearer` can be swapped for JWKS-verified OAuth 2.1 / OIDC JWTs mapping `scope` claims to `Principal.profile` and `allowedTools`.

---

Built by **Yurii Volf** · [yuriivolf.dev](https://yuriivolf.dev) · [yurii.volf.dev@gmail.com](mailto:yurii.volf.dev@gmail.com)
