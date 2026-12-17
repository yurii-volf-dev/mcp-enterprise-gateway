import crypto from "node:crypto";
import { constantTimeEqual } from "./policy.js";

export type ApprovalStatus = "pending" | "approved" | "consumed";

export interface ApprovalRecord {
  approvalId: string;
  challengeCode: string;
  toolName: string;
  payloadHash: string;
  requestedBy: string;
  createdAt: number;
  expiresAt: number;
  status: ApprovalStatus;
  approvedBy?: string | undefined;
  approvedAt?: number | undefined;
  consumedAt?: number | undefined;
}

export type ApprovalApproveResult =
  | { ok: true; record: ApprovalRecord }
  | { ok: false; code: "NOT_FOUND" | "EXPIRED" | "INVALID_SECRET" | "INVALID_CHALLENGE" | "INVALID_STATE"; message: string };

export type ApprovalConsumeResult =
  | { ok: true; record: ApprovalRecord }
  | { ok: false; code: "NOT_FOUND" | "NOT_APPROVED" | "ALREADY_CONSUMED" | "EXPIRED" | "TOOL_MISMATCH" | "PAYLOAD_HASH_MISMATCH"; message: string };

function sortJsonValue(val: unknown): unknown {
  if (Array.isArray(val)) {
    return val.map(sortJsonValue);
  }
  if (typeof val === "object" && val !== null) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(val as Record<string, unknown>).sort()) {
      const child = (val as Record<string, unknown>)[key];
      if (child !== undefined) {
        out[key] = sortJsonValue(child);
      }
    }
    return out;
  }
  return val;
}

function generateChallengeCode(): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(6);
  let out = "";
  for (let i = 0; i < 6; i++) {
    const b = bytes[i] ?? 0;
    out += alphabet[b % alphabet.length];
  }
  return out;
}

/**
 * Enforces SHA-256 payload-bound, single-use human operator approval gates for high-risk tools.
 */
export class ApprovalGate {
  private readonly ttlMs: number;
  private readonly records = new Map<string, ApprovalRecord>();

  constructor(ttlMs = 300_000) {
    this.ttlMs = ttlMs;
  }

  /**
   * Computes a deterministic SHA-256 payload digest bound to tool name and canonicalized args
   * (excluding `approvalId` itself so replay/submission carries the exact same payload hash).
   */
  canonicalHash(toolName: string, args: Record<string, unknown>): string {
    const sanitizedArgs: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(args)) {
      if (k !== "approvalId" && v !== undefined) {
        sanitizedArgs[k] = v;
      }
    }
    const canonical = JSON.stringify({
      toolName,
      args: sortJsonValue(sanitizedArgs),
    });
    return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
  }

  requestApproval(
    principalId: string,
    toolName: string,
    args: Record<string, unknown>,
    now: number = Date.now(),
  ): ApprovalRecord {
    const approvalId = crypto.randomUUID();
    const challengeCode = generateChallengeCode();
    const payloadHash = this.canonicalHash(toolName, args);

    const record: ApprovalRecord = {
      approvalId,
      challengeCode,
      toolName,
      payloadHash,
      requestedBy: principalId,
      createdAt: now,
      expiresAt: now + this.ttlMs,
      status: "pending",
    };

    this.records.set(approvalId, record);
    return { ...record };
  }

  approve(
    approvalId: string,
    challengeCode: string,
    operatorSecret: string,
    expectedOperatorSecret: string,
    approvedBy: string,
    now: number = Date.now(),
  ): ApprovalApproveResult {
    if (!constantTimeEqual(operatorSecret, expectedOperatorSecret)) {
      return { ok: false, code: "INVALID_SECRET", message: "Operator secret is invalid" };
    }

    const record = this.records.get(approvalId);
    if (record === undefined) {
      return { ok: false, code: "NOT_FOUND", message: `Approval "${approvalId}" not found` };
    }
    if (now > record.expiresAt) {
      return { ok: false, code: "EXPIRED", message: `Approval "${approvalId}" has expired` };
    }
    if (record.status !== "pending") {
      return {
        ok: false,
        code: "INVALID_STATE",
        message: `Approval "${approvalId}" is in status "${record.status}" and cannot be approved`,
      };
    }
    if (!constantTimeEqual(challengeCode.trim().toUpperCase(), record.challengeCode)) {
      return { ok: false, code: "INVALID_CHALLENGE", message: "Challenge code mismatch" };
    }

    record.status = "approved";
    record.approvedBy = approvedBy;
    record.approvedAt = now;
    return { ok: true, record: { ...record } };
  }

  consumeApproval(
    approvalId: string,
    toolName: string,
    args: Record<string, unknown>,
    now: number = Date.now(),
  ): ApprovalConsumeResult {
    const record = this.records.get(approvalId);
    if (record === undefined) {
      return { ok: false, code: "NOT_FOUND", message: `Approval "${approvalId}" not found` };
    }
    if (record.status === "consumed") {
      return {
        ok: false,
        code: "ALREADY_CONSUMED",
        message: `Approval "${approvalId}" has already been consumed`,
      };
    }
    if (record.status !== "approved") {
      return {
        ok: false,
        code: "NOT_APPROVED",
        message: `Approval "${approvalId}" has not been approved yet (status: ${record.status})`,
      };
    }
    if (now > record.expiresAt) {
      return { ok: false, code: "EXPIRED", message: `Approval "${approvalId}" has expired` };
    }
    if (record.toolName !== toolName) {
      return {
        ok: false,
        code: "TOOL_MISMATCH",
        message: `Approval "${approvalId}" is bound to "${record.toolName}", not "${toolName}"`,
      };
    }

    const actualHash = this.canonicalHash(toolName, args);
    if (!constantTimeEqual(actualHash, record.payloadHash)) {
      return {
        ok: false,
        code: "PAYLOAD_HASH_MISMATCH",
        message: "Tool arguments do not match the approved SHA-256 payload digest",
      };
    }

    record.status = "consumed";
    record.consumedAt = now;
    return { ok: true, record: { ...record } };
  }

  countPending(now: number = Date.now()): number {
    let count = 0;
    for (const record of this.records.values()) {
      if (record.status === "pending" && now <= record.expiresAt) {
        count++;
      }
    }
    return count;
  }
}
