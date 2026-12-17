import crypto from "node:crypto";
import type { Principal, Profile, ToolDefinition } from "../protocol/types.js";

/**
 * Compares two secrets in constant time by hashing both to fixed 32-byte digests first.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const hashA = crypto.createHash("sha256").update(a, "utf8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export interface PolicyConfig {
  readonlyToken: string;
  adminToken: string;
  allowUnauthenticatedReadonly?: boolean | undefined;
}

/**
 * Authenticates callers via Bearer tokens and enforces least-privilege tool access control.
 */
export class PolicyEngine {
  private readonly readonlyToken: string;
  private readonly adminToken: string;
  private readonly allowUnauthenticatedReadonly: boolean;

  constructor(config: PolicyConfig) {
    this.readonlyToken = config.readonlyToken;
    this.adminToken = config.adminToken;
    this.allowUnauthenticatedReadonly = config.allowUnauthenticatedReadonly ?? false;
  }

  authenticateBearer(authHeader: string | undefined): Principal | null {
    if (authHeader === undefined || authHeader.trim() === "") {
      if (this.allowUnauthenticatedReadonly) {
        return { id: "anonymous-readonly", profile: "readonly" };
      }
      return null;
    }

    const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
    if (match === null || match[1] === undefined) {
      return null;
    }
    const token = match[1].trim();
    if (token.length === 0) {
      return null;
    }

    if (constantTimeEqual(token, this.adminToken)) {
      return { id: "http-admin", profile: "admin" };
    }
    if (constantTimeEqual(token, this.readonlyToken)) {
      return { id: "http-readonly", profile: "readonly" };
    }
    return null;
  }

  canAccessProfile(principalProfile: Profile, requiredProfile: Profile): boolean {
    if (principalProfile === "admin") {
      return true;
    }
    return requiredProfile === "readonly";
  }

  canAccessTool(principal: Principal, tool: Pick<ToolDefinition, "name" | "requiredProfile">): boolean {
    if (!this.canAccessProfile(principal.profile, tool.requiredProfile)) {
      return false;
    }
    if (principal.allowedTools !== undefined) {
      return principal.allowedTools.includes(tool.name);
    }
    return true;
  }
}
