import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { ApprovalGate } from "../src/security/approval.js";
import { AuditLogger } from "../src/security/audit.js";
import { PolicyEngine } from "../src/security/policy.js";
import { SlidingWindowRateLimiter } from "../src/security/rateLimiter.js";
import { resolveSafeWorkspacePath, runAllowlistedCommand } from "../src/security/sandbox.js";

describe("PolicyEngine", () => {
  const policy = new PolicyEngine({
    readonlyToken: "ro-secret-1",
    adminToken: "admin-secret-2",
  });

  it("authenticates readonly and admin Bearer tokens and rejects invalid headers", () => {
    const ro = policy.authenticateBearer("Bearer ro-secret-1");
    assert.equal(ro?.profile, "readonly");

    const admin = policy.authenticateBearer("Bearer admin-secret-2");
    assert.equal(admin?.profile, "admin");

    assert.equal(policy.authenticateBearer(undefined), null);
    assert.equal(policy.authenticateBearer("Basic abc"), null);
    assert.equal(policy.authenticateBearer("Bearer wrong"), null);
  });

  it("enforces profile RBAC and optional tool allowlists", () => {
    const roPrincipal = { id: "ro", profile: "readonly" as const };
    const adminPrincipal = { id: "admin", profile: "admin" as const };

    assert.equal(policy.canAccessTool(roPrincipal, { name: "system_health", requiredProfile: "readonly" }), true);
    assert.equal(policy.canAccessTool(roPrincipal, { name: "deploy_preview_release", requiredProfile: "admin" }), false);
    assert.equal(policy.canAccessTool(adminPrincipal, { name: "deploy_preview_release", requiredProfile: "admin" }), true);

    const scoped = { id: "scoped", profile: "admin" as const, allowedTools: ["system_health"] };
    assert.equal(policy.canAccessTool(scoped, { name: "system_health", requiredProfile: "readonly" }), true);
    assert.equal(policy.canAccessTool(scoped, { name: "deploy_preview_release", requiredProfile: "admin" }), false);
  });
});

describe("Sandbox path and command guards", () => {
  it("reads valid workspace files and blocks traversal, secret patterns, and symlink escapes", async () => {
    const tmpBase = await fs.mkdtemp(path.join(os.tmpdir(), "mcp-gw-sandbox-"));
    const workspace = path.join(tmpBase, "workspace");
    const outsideFile = path.join(tmpBase, "outside-secret.txt");
    try {
      await fs.mkdir(path.join(workspace, "docs"), { recursive: true });
      await fs.writeFile(path.join(workspace, "docs", "runbook.md"), "ok\n", "utf8");
      await fs.writeFile(path.join(workspace, ".env"), "SECRET=123\n", "utf8");
      await fs.writeFile(path.join(workspace, "credentials.json"), "{}\n", "utf8");
      await fs.writeFile(outsideFile, "do-not-read\n", "utf8");
      await fs.symlink(outsideFile, path.join(workspace, "docs", "escape-link.txt"));

      const safe = await resolveSafeWorkspacePath(workspace, "docs/runbook.md");
      assert.equal(safe, await fs.realpath(path.join(workspace, "docs", "runbook.md")));

      await assert.rejects(() => resolveSafeWorkspacePath(workspace, "../outside-secret.txt"), /traversal/i);
      await assert.rejects(() => resolveSafeWorkspacePath(workspace, "/etc/passwd"), /Absolute/i);
      await assert.rejects(() => resolveSafeWorkspacePath(workspace, ".env"), /restricted/i);
      await assert.rejects(() => resolveSafeWorkspacePath(workspace, "credentials.json"), /restricted/i);
      await assert.rejects(() => resolveSafeWorkspacePath(workspace, "docs/id_ed25519"), /restricted/i);
      await assert.rejects(() => resolveSafeWorkspacePath(workspace, "docs/escape-link.txt"), /escapes workspace/i);
    } finally {
      await fs.rm(tmpBase, { recursive: true, force: true });
    }
  });

  it("blocks disallowed binaries and dangerous git flags while permitting safe git commands", async () => {
    await assert.rejects(() => runAllowlistedCommand("sh", ["-c", "echo hi"], { cwd: process.cwd() }), /allowlist/i);
    await assert.rejects(() => runAllowlistedCommand("git", ["-c", "core.editor=evil", "status"], { cwd: process.cwd() }), /Forbidden git flag/i);
    await assert.rejects(() => runAllowlistedCommand("git", ["--git-dir=/tmp", "status"], { cwd: process.cwd() }), /Forbidden git flag/i);
    await assert.rejects(() => runAllowlistedCommand("git", ["push"], { cwd: process.cwd() }), /not allowlisted/i);

    const res = await runAllowlistedCommand("git", ["--version"], { cwd: process.cwd() });
    assert.match(res.stdout, /git version/i);
  });
});

describe("ApprovalGate", () => {
  const OPERATOR_SECRET = "op-secret-xyz";

  it("completes request -> approve -> consume and blocks tampering, replay, bad secrets, and expiry", () => {
    const gate = new ApprovalGate(60_000);
    const t0 = 1_000_000;
    const args = { service: "api-gateway", version: "2.0.0" };

    const pending = gate.requestApproval("admin-1", "deploy_preview_release", args, t0);
    assert.equal(pending.status, "pending");
    assert.equal(gate.countPending(t0), 1);

    // Wrong operator secret
    const badSec = gate.approve(pending.approvalId, pending.challengeCode, "wrong-secret", OPERATOR_SECRET, "alice", t0 + 100);
    assert.equal(badSec.ok, false);
    if (!badSec.ok) assert.equal(badSec.code, "INVALID_SECRET");

    // Wrong challenge code
    const badCode = gate.approve(pending.approvalId, "ZZZZZZ", OPERATOR_SECRET, OPERATOR_SECRET, "alice", t0 + 200);
    assert.equal(badCode.ok, false);
    if (!badCode.ok) assert.equal(badCode.code, "INVALID_CHALLENGE");

    // Consume before approval fails
    const unapproved = gate.consumeApproval(pending.approvalId, "deploy_preview_release", args, t0 + 300);
    assert.equal(unapproved.ok, false);
    if (!unapproved.ok) assert.equal(unapproved.code, "NOT_APPROVED");

    // Approve properly
    const okApprove = gate.approve(pending.approvalId, pending.challengeCode.toLowerCase(), OPERATOR_SECRET, OPERATOR_SECRET, "alice", t0 + 400);
    assert.equal(okApprove.ok, true);
    assert.equal(gate.countPending(t0 + 400), 0);

    // Argument tamper after approval MUST fail
    const tampered = gate.consumeApproval(
      pending.approvalId,
      "deploy_preview_release",
      { service: "api-gateway", version: "2.0.1" },
      t0 + 500,
    );
    assert.equal(tampered.ok, false);
    if (!tampered.ok) assert.equal(tampered.code, "PAYLOAD_HASH_MISMATCH");

    // Exact approved payload consumes once cleanly
    const consumed = gate.consumeApproval(pending.approvalId, "deploy_preview_release", args, t0 + 600);
    assert.equal(consumed.ok, true);

    // Replay attack MUST fail
    const replay = gate.consumeApproval(pending.approvalId, "deploy_preview_release", args, t0 + 700);
    assert.equal(replay.ok, false);
    if (!replay.ok) assert.equal(replay.code, "ALREADY_CONSUMED");

    // Expired approval request MUST fail
    const expReq = gate.requestApproval("admin-1", "deploy_preview_release", args, t0);
    const expApprove = gate.approve(expReq.approvalId, expReq.challengeCode, OPERATOR_SECRET, OPERATOR_SECRET, "alice", t0 + 60_001);
    assert.equal(expApprove.ok, false);
    if (!expApprove.ok) assert.equal(expApprove.code, "EXPIRED");
  });
});

describe("SlidingWindowRateLimiter & AuditLogger", () => {
  it("enforces sliding-window quotas and resets once the window slides past", () => {
    const rl = new SlidingWindowRateLimiter(2, 10_000);
    assert.equal(rl.check("p1:tool", 1_000).allowed, true);
    assert.equal(rl.check("p1:tool", 2_000).allowed, true);

    const blocked = rl.check("p1:tool", 3_000);
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.retryAfterMs, 8_000);

    const afterSlide = rl.check("p1:tool", 11_001);
    assert.equal(afterSlide.allowed, true);
  });

  it("redacts sensitive fields, Bearer tokens, and email addresses in audit logs", () => {
    const lines: string[] = [];
    const logger = new AuditLogger((line) => lines.push(line));

    logger.log({
      event: "test.redaction",
      principalId: "admin",
      outcome: "allowed",
      details: {
        token: "super-secret-token",
        challengeCode: "ABC123",
        nested: {
          authorization: "Bearer raw-jwt-value",
          note: "Contact user@example.com with Bearer inline-token-xyz",
        },
      },
    });

    assert.equal(lines.length, 1);
    const raw = lines[0] ?? "";
    assert.doesNotMatch(raw, /super-secret-token|ABC123|raw-jwt-value|inline-token-xyz|user@example\.com/);
    assert.match(raw, /\[REDACTED\]/);
    assert.match(raw, /\[REDACTED_EMAIL\]/);
  });
});
