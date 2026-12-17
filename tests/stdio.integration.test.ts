import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { describe, it } from "node:test";

const ENTRYPOINT = path.resolve(import.meta.dirname, "../src/index.js");
const WORKSPACE_ROOT = path.resolve(import.meta.dirname, "../..");

describe("Stdio NDJSON transport integration", () => {
  it("handles initialize, tools/list, tools/call, invalid JSON, and keeps stdout purely JSON-RPC", async () => {
    const child = spawn(
      process.execPath,
      [ENTRYPOINT, "--transport", "stdio", "--profile", "readonly", "--workspace-root", WORKSPACE_ROOT],
      { stdio: ["pipe", "pipe", "pipe"] },
    );

    let stdoutBuf = "";
    let stderrBuf = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdoutBuf += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderrBuf += chunk;
    });

    const requests = [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      "{invalid-json",
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "system_health", arguments: {} } }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "workspace_read_doc", arguments: { path: "docs/sample-runbook.md" } },
      }),
    ];

    for (const line of requests) {
      child.stdin.write(`${line}\n`);
    }
    child.stdin.end();

    const exitCode = await new Promise<number | null>((resolve) => {
      child.once("close", resolve);
    });
    assert.equal(exitCode, 0);

    const outLines = stdoutBuf
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    // 5 responses expected (notifications/initialized produces no stdout line)
    assert.equal(outLines.length, 5);

    const parsed = outLines.map((line) => JSON.parse(line) as {
      jsonrpc: string;
      id: number | null;
      result?: Record<string, unknown>;
      error?: { code: number };
    });

    assert.equal(parsed[0]?.id, 1);
    assert.equal(parsed[0]?.result?.["protocolVersion"], "2025-03-26");

    assert.equal(parsed[1]?.id, null);
    assert.equal(parsed[1]?.error?.code, -32700);

    assert.equal(parsed[2]?.id, 2);
    const tools = (parsed[2]?.result?.["tools"] as Array<{ name: string }>) ?? [];
    assert.equal(tools.some((t) => t.name === "system_health"), true);
    assert.equal(tools.some((t) => t.name === "deploy_preview_release"), false);

    assert.equal(parsed[3]?.id, 3);
    const healthContent = parsed[3]?.result?.["content"] as Array<{ text: string }>;
    assert.match(healthContent[0]?.text ?? "", /"status": "ok"/);

    assert.equal(parsed[4]?.id, 4);
    const docContent = parsed[4]?.result?.["content"] as Array<{ text: string }>;
    assert.match(docContent[0]?.text ?? "", /Operations Runbook/);

    // Audit events must go to stderr, leaving stdout unpolluted
    assert.match(stderrBuf, /"event":"mcp\.initialized"/);
    assert.match(stderrBuf, /"event":"tool\.call"/);
  });
});
