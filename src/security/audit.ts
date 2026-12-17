export interface AuditEvent {
  timestamp: string;
  event: string;
  principalId?: string | undefined;
  profile?: string | undefined;
  tool?: string | undefined;
  outcome: "allowed" | "denied" | "error" | "rate_limited" | "approval_required" | "approved";
  details?: Record<string, unknown> | undefined;
}

const SENSITIVE_KEY_RE = /^(token|secret|password|authorization|api[_-]?key|challengecode|operatorsecret|x-operator-secret)$/i;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/=-]+/gi;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;

function redactString(value: string): string {
  return value.replace(BEARER_RE, "Bearer [REDACTED]").replace(EMAIL_RE, "[REDACTED_EMAIL]");
}

/**
 * Recursively clones and redacts sensitive fields, Bearer tokens, and email addresses.
 */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 8) {
    return "[MAX_DEPTH]";
  }
  if (typeof value === "string") {
    return redactString(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => redactValue(item, depth + 1));
  }
  if (typeof value === "object" && value !== null) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = redactValue(v, depth + 1);
      }
    }
    return out;
  }
  return value;
}

export type AuditSink = (line: string) => void;

/**
 * Emits structured, redacted JSON audit events to stderr (never stdout) or an injectable sink.
 */
export class AuditLogger {
  private readonly sink: AuditSink;

  constructor(sink?: AuditSink) {
    this.sink = sink ?? ((line: string) => process.stderr.write(`${line}\n`));
  }

  log(event: Omit<AuditEvent, "timestamp">): void {
    const record: AuditEvent = {
      timestamp: new Date().toISOString(),
      ...event,
      ...(event.details !== undefined
        ? { details: redactValue(event.details) as Record<string, unknown> }
        : {}),
    };
    this.sink(JSON.stringify(record));
  }
}
