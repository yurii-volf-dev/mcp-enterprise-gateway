import type { Profile } from "../config.js";

export type { Profile };

export type JsonRpcId = string | number | null;

export const JsonRpcErrorCode = {
  ParseError: -32700,
  InvalidRequest: -32600,
  MethodNotFound: -32601,
  InvalidParams: -32602,
  InternalError: -32603,
  Unauthorized: -32001,
  Forbidden: -32003,
  RateLimited: -32029,
} as const;

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: JsonRpcId;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcErrorObject {
  code: number;
  message: string;
  data?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: JsonRpcId;
  result?: unknown;
  error?: JsonRpcErrorObject;
}

export interface Principal {
  id: string;
  profile: Profile;
  allowedTools?: readonly string[] | undefined;
}

export interface JsonSchemaProperty {
  type: "string" | "number" | "integer" | "boolean" | "array";
  description?: string | undefined;
  enum?: readonly (string | number)[] | undefined;
  minLength?: number | undefined;
  maxLength?: number | undefined;
  minimum?: number | undefined;
  maximum?: number | undefined;
  pattern?: string | undefined;
  items?: {
    type: "string" | "number" | "integer" | "boolean";
  } | undefined;
}

export interface ToolInputSchema {
  type: "object";
  properties: Record<string, JsonSchemaProperty>;
  required?: readonly string[] | undefined;
  additionalProperties: false;
}

export interface ToolExecutionContext {
  principal: Principal;
  requestId: JsonRpcId;
}

export interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  isError?: boolean | undefined;
}

export interface ToolDefinition {
  name: string;
  description: string;
  requiredProfile: Profile;
  requiresApproval?: boolean | undefined;
  inputSchema: ToolInputSchema;
  handler: (args: Record<string, unknown>, ctx: ToolExecutionContext) => Promise<ToolResult>;
}

export interface ResourceDefinition {
  uri: string;
  name: string;
  description: string;
  mimeType: string;
  read: () => Promise<string>;
}
