import type { ToolDefinition } from "../protocol/types.js";

export const TELEMETRY_SERVICES = [
  "api-gateway",
  "worker-queue",
  "rag-indexer",
  "settlement-engine",
] as const;

type TelemetryService = (typeof TELEMETRY_SERVICES)[number];

interface ServiceTelemetrySnapshot {
  status: "healthy" | "degraded";
  p95LatencyMs: number;
  errorRatePercent: number;
  requestsPerMinute: number;
  activeWorkers: number;
}

const TELEMETRY_DATA: Record<TelemetryService, ServiceTelemetrySnapshot> = {
  "api-gateway": {
    status: "healthy",
    p95LatencyMs: 24,
    errorRatePercent: 0.04,
    requestsPerMinute: 1840,
    activeWorkers: 4,
  },
  "worker-queue": {
    status: "healthy",
    p95LatencyMs: 68,
    errorRatePercent: 0.12,
    requestsPerMinute: 420,
    activeWorkers: 8,
  },
  "rag-indexer": {
    status: "healthy",
    p95LatencyMs: 112,
    errorRatePercent: 0.08,
    requestsPerMinute: 145,
    activeWorkers: 2,
  },
  "settlement-engine": {
    status: "healthy",
    p95LatencyMs: 41,
    errorRatePercent: 0.0,
    requestsPerMinute: 96,
    activeWorkers: 2,
  },
};

export function createServiceMetricsTool(): ToolDefinition {
  return {
    name: "service_metrics_query",
    description: "Queries structured telemetry metrics for an allowlisted internal service over a bounded time window.",
    requiredProfile: "readonly",
    inputSchema: {
      type: "object",
      properties: {
        service: {
          type: "string",
          description: "Target service name.",
          enum: TELEMETRY_SERVICES,
        },
        windowMinutes: {
          type: "integer",
          description: "Aggregation window in minutes (1 to 1440, default 15).",
          minimum: 1,
          maximum: 1440,
        },
      },
      required: ["service"],
      additionalProperties: false,
    },
    handler: async (args) => {
      const service = String(args["service"]) as TelemetryService;
      const windowMinutes = typeof args["windowMinutes"] === "number" ? args["windowMinutes"] : 15;
      const snapshot = TELEMETRY_DATA[service];
      return {
        content: [
          {
            type: "text",
            text: JSON.stringify({
              service,
              windowMinutes,
              capturedAt: new Date().toISOString(),
              metrics: snapshot,
            }),
          },
        ],
      };
    },
  };
}
