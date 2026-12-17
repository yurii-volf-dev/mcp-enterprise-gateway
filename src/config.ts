import path from "node:path";

export type TransportMode = "stdio" | "http";
export type Profile = "readonly" | "admin";

export interface GatewayConfig {
  transport: TransportMode;
  host: string;
  port: number;
  defaultProfile: Profile;
  readonlyToken: string;
  adminToken: string;
  operatorSecret: string;
  allowedOrigins: readonly string[];
  workspaceRoot: string;
  rateLimitMax: number;
  rateLimitWindowMs: number;
  approvalTtlMs: number;
  maxBodyBytes: number;
  allowUnauthenticatedReadonly: boolean;
}

function parsePositiveInt(raw: string | undefined, fallback: number, name: string): number {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`Invalid positive integer for ${name}: "${raw}"`);
  }
  return parsed;
}

function parseProfile(raw: string | undefined, fallback: Profile): Profile {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  if (raw === "readonly" || raw === "admin") {
    return raw;
  }
  throw new Error(`Invalid profile "${raw}". Expected "readonly" or "admin".`);
}

function parseTransport(raw: string | undefined, fallback: TransportMode): TransportMode {
  if (raw === undefined || raw.trim() === "") {
    return fallback;
  }
  if (raw === "stdio" || raw === "http") {
    return raw;
  }
  throw new Error(`Invalid transport "${raw}". Expected "stdio" or "http".`);
}

/**
 * Loads gateway configuration from CLI flags and environment variables with safe defaults.
 */
export function loadConfig(
  argv: readonly string[] = process.argv.slice(2),
  env: NodeJS.ProcessEnv = process.env,
): GatewayConfig {
  let cliTransport: string | undefined;
  let cliProfile: string | undefined;
  let cliHost: string | undefined;
  let cliPort: string | undefined;
  let cliWorkspaceRoot: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === "--transport" && next !== undefined) {
      cliTransport = next;
      i++;
    } else if (arg === "--profile" && next !== undefined) {
      cliProfile = next;
      i++;
    } else if (arg === "--host" && next !== undefined) {
      cliHost = next;
      i++;
    } else if (arg === "--port" && next !== undefined) {
      cliPort = next;
      i++;
    } else if (arg === "--workspace-root" && next !== undefined) {
      cliWorkspaceRoot = next;
      i++;
    }
  }

  const transport = parseTransport(cliTransport ?? env["MCP_TRANSPORT"], "http");
  const defaultProfile = parseProfile(cliProfile ?? env["MCP_DEFAULT_PROFILE"], "readonly");
  const host = (cliHost ?? env["MCP_HOST"] ?? "127.0.0.1").trim() || "127.0.0.1";
  const port = parsePositiveInt(cliPort ?? env["MCP_PORT"], 3333, "MCP_PORT");
  const workspaceRoot = path.resolve(cliWorkspaceRoot ?? env["MCP_WORKSPACE_ROOT"] ?? process.cwd());

  const originsRaw = env["MCP_ALLOWED_ORIGINS"] ?? "http://localhost:3333,http://127.0.0.1:3333";
  const allowedOrigins = originsRaw
    .split(",")
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);

  return {
    transport,
    host,
    port,
    defaultProfile,
    readonlyToken: env["MCP_READONLY_TOKEN"] ?? "demo-readonly-token-change-me",
    adminToken: env["MCP_ADMIN_TOKEN"] ?? "demo-admin-token-change-me",
    operatorSecret: env["MCP_OPERATOR_SECRET"] ?? "demo-operator-secret-change-me",
    allowedOrigins,
    workspaceRoot,
    rateLimitMax: parsePositiveInt(env["MCP_RATE_LIMIT_MAX"], 30, "MCP_RATE_LIMIT_MAX"),
    rateLimitWindowMs: parsePositiveInt(env["MCP_RATE_LIMIT_WINDOW_MS"], 60_000, "MCP_RATE_LIMIT_WINDOW_MS"),
    approvalTtlMs: parsePositiveInt(env["MCP_APPROVAL_TTL_MS"], 300_000, "MCP_APPROVAL_TTL_MS"),
    maxBodyBytes: parsePositiveInt(env["MCP_MAX_BODY_BYTES"], 65_536, "MCP_MAX_BODY_BYTES"),
    allowUnauthenticatedReadonly: env["MCP_ALLOW_UNAUTH_READONLY"] === "true",
  };
}
