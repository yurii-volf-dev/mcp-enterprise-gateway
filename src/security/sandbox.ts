import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

const BLOCKED_PATH_PATTERNS: readonly RegExp[] = [
  /^\.env($|\.)/i,
  /\.pem$/i,
  /\.key$/i,
  /^id_rsa(\.pub)?$/i,
  /^id_ed25519(\.pub)?$/i,
  /secret/i,
  /credential/i,
];

const FORBIDDEN_GIT_FLAGS = new Set([
  "-c",
  "--config-env",
  "--git-dir",
  "--work-tree",
  "--exec-path",
  "--upload-pack",
  "--receive-pack",
]);

const ALLOWED_GIT_SUBCOMMANDS = new Set(["status", "rev-parse", "log", "--version"]);

export interface CommandResult {
  stdout: string;
  stderr: string;
}

/**
 * Resolves a workspace-relative path safely, blocking null bytes, absolute paths,
 * `..` traversal, secret file patterns, and symlink escapes outside `workspaceRoot`.
 */
export async function resolveSafeWorkspacePath(
  workspaceRoot: string,
  relativePath: string,
): Promise<string> {
  if (relativePath.includes("\0")) {
    throw new Error("Path contains null byte");
  }
  const trimmed = relativePath.trim();
  if (trimmed.length === 0) {
    throw new Error("Path must not be empty");
  }
  if (path.isAbsolute(trimmed)) {
    throw new Error("Absolute paths are not permitted");
  }

  const segments = trimmed.split(/[\\/]+/);
  for (const seg of segments) {
    if (seg === "..") {
      throw new Error("Path traversal ('..') is not permitted");
    }
    for (const pattern of BLOCKED_PATH_PATTERNS) {
      if (pattern.test(seg)) {
        throw new Error(`Access to restricted file pattern "${seg}" is denied`);
      }
    }
  }

  const realRoot = await fs.realpath(workspaceRoot);
  const candidate = path.resolve(realRoot, trimmed);

  if (candidate !== realRoot && !candidate.startsWith(realRoot + path.sep)) {
    throw new Error("Resolved path escapes workspace root");
  }

  const realTarget = await fs.realpath(candidate);
  if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
    throw new Error("Symlink target escapes workspace root");
  }

  const targetBase = path.basename(realTarget);
  for (const pattern of BLOCKED_PATH_PATTERNS) {
    if (pattern.test(targetBase)) {
      throw new Error(`Access to restricted file pattern "${targetBase}" is denied`);
    }
  }

  return realTarget;
}

/**
 * Executes an explicitly allowlisted command via shell-free `execFile` with strict flag guards.
 */
export async function runAllowlistedCommand(
  binary: string,
  args: readonly string[],
  options: { cwd: string; timeoutMs?: number; maxBufferBytes?: number },
): Promise<CommandResult> {
  if (binary !== "git") {
    throw new Error(`Command "${binary}" is not in the gateway allowlist`);
  }
  if (args.length === 0) {
    throw new Error("Missing git subcommand");
  }

  for (const arg of args) {
    if (arg.includes("\0")) {
      throw new Error("Command argument contains null byte");
    }
    const flagHead = arg.split("=")[0] ?? arg;
    if (FORBIDDEN_GIT_FLAGS.has(flagHead)) {
      throw new Error(`Forbidden git flag "${flagHead}"`);
    }
  }

  const subcommand = args[0];
  if (subcommand === undefined || !ALLOWED_GIT_SUBCOMMANDS.has(subcommand)) {
    throw new Error(`Git subcommand "${String(subcommand)}" is not allowlisted`);
  }

  const { stdout, stderr } = await execFileAsync(binary, [...args], {
    cwd: options.cwd,
    shell: false,
    timeout: options.timeoutMs ?? 5_000,
    maxBuffer: options.maxBufferBytes ?? 65_536,
    env: {
      PATH: process.env["PATH"] ?? "/usr/local/bin:/usr/bin:/bin",
      HOME: process.env["HOME"] ?? "/tmp",
    },
  });

  return { stdout, stderr };
}
