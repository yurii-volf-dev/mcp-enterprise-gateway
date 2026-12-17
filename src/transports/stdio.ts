import readline from "node:readline";
import type { Readable, Writable } from "node:stream";
import type { Profile } from "../config.js";
import type { McpGatewayServer } from "../protocol/mcpServer.js";
import { JsonRpcErrorCode, type Principal } from "../protocol/types.js";

export interface StdioTransportOptions {
  server: McpGatewayServer;
  profile: Profile;
  input?: Readable | undefined;
  output?: Writable | undefined;
}

export interface StdioTransportHandle {
  closed: Promise<void>;
  close: () => void;
}

/**
 * Starts newline-delimited JSON-RPC over stdio. Never writes diagnostic logs to stdout.
 */
export function startStdioTransport(options: StdioTransportOptions): StdioTransportHandle {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const principal: Principal = {
    id: `stdio-${options.profile}`,
    profile: options.profile,
  };

  const rl = readline.createInterface({
    input,
    crlfDelay: Infinity,
  });

  // Process lines sequentially so responses preserve deterministic request ordering.
  let queue = Promise.resolve();

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (trimmed.length === 0) {
      return;
    }

    queue = queue.then(async () => {
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        output.write(
          `${JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: JsonRpcErrorCode.ParseError, message: "Parse error" },
          })}\n`,
        );
        return;
      }

      const response = await options.server.handleMessage(parsed, principal);
      if (response !== null) {
        output.write(`${JSON.stringify(response)}\n`);
      }
    });
  });

  const closed = new Promise<void>((resolve) => {
    rl.once("close", () => {
      void queue.finally(() => resolve());
    });
  });

  return {
    closed,
    close: () => {
      rl.close();
    },
  };
}
