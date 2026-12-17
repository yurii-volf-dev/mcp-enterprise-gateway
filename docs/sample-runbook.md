# Operations Runbook — Gateway Security & Deployment

## 1. Access Profiles

- **Readonly Profile (`readonly`)**:
  - Allowed tools: `system_health`, `workspace_read_doc`, `git_status_safe`, `service_metrics_query`.
  - Denied tools: mutating or staging deployment tools (`deploy_preview_release`) are hidden from `tools/list` and blocked at `tools/call`.
- **Admin Profile (`admin`)**:
  - Allowed tools: all `readonly` tools plus `deploy_preview_release`.
  - Live deployments (`dryRun: false`) require an explicit payload-bound SHA-256 human approval via `POST /approvals/:id/approve`.

## 2. Incident Response Checklist

1. Check `/health` for gateway liveness and active approval count.
2. Inspect `service_metrics_query` across `api-gateway`, `worker-queue`, `rag-indexer`, and `settlement-engine`.
3. Never commit `.env`, private keys, or credentials to version control; all secrets are blocked from `workspace_read_doc` and redacted in audit logs.
