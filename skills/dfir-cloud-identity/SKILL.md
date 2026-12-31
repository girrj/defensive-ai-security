---
name: dfir-cloud-identity
description: "Investigate authorized cloud and identity audit exports from Google Cloud, Google Workspace, AWS and Azure for account misuse, role changes and data access (클라우드·계정 포렌식). Use for suspicious API actions or IAM changes and evidence coverage."
license: MIT
---

# Cloud and identity triage (클라우드·계정 포렌식)

## Inputs and boundaries
- Confirm authorized tenant/account/project/subscription, resource, time window, log class, read permissions, retention and export source. Use approved read-only identity, or supplied redacted logs.
- No live credential reads, token export, permission changes, account disabling, IAM modification, external data transfer, or queries outside the scoped tenant without explicit authorization.

## Workflow
1. Inventory available control-plane, data-plane, authentication, policy-denied and workload logs separately. Verify logging was configured for the relevant service and time, that read permissions cover the class, and that the export/query was complete. Missing data-access logs do not prove no access.
2. For Google Cloud Audit Logs, distinguish Admin Activity, Data Access, System Event and Policy Denied; verify service-specific logging and role scope before using a zero-result query. Use the actual resource and method, principal, authorization and status where recorded.
3. For AWS CloudTrail, use eventTime, eventSource, eventName, userIdentity, region, eventID and result fields where available. Resolve assumed roles/session context and distinguish request, API outcome, and resource state. Data events and omitted/truncated fields require separate coverage checks.
4. For Azure Activity Log, treat it as management-operation evidence, not a complete record of sign-in, authorization-denied or data-plane activity. Correlate Entra sign-in/audit and appropriate resource logs when available. Check initiation vs completion and scope, before assuming an attempted role change succeeded.
5. In a Google Workspace Drive audit export, use the document ID to correlate sharing changes (공유 권한 변경) with subsequent file access events (파일 접근). For `change_user_access`, check the target and previous/new permission. For `access_item_content`, record the actor and API method when available. To determine whether the recipient used that access, check for activity attributed to that recipient. A Download/View-only export can omit app access through Workspace APIs. Verify the file owner's edition and the export's event filters before drawing conclusions from missing events.
6. Corroborate actor/session and changed resource with independent state/audit evidence; source IP alone is not a person. Record clock differences, impersonation/delegation, absence of audit categories, query failures and ingestion delays. Propose an approved next check or containment recommendation only.

## Output
Deliver a timeline with evidence ID, event ID, scope, actor/session, requested action, outcome, confidence and data coverage. Explain confirmed versus suspected access, missing log classes and next scoped review; no private credential values.

## Sources (checked 2026-12-31)
- [Google Cloud Audit Logs](https://docs.cloud.google.com/logging/docs/audit) — log classes and permissions vary by service and bucket.
- [AWS CloudTrail record fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html) — optional fields, schema versions and event semantics.
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) — management operations, limits and retention.
- [Google Workspace Drive log events](https://knowledge.workspace.google.com/admin/reports/drive-log-events) and [Drive audit event schema](https://developers.google.com/workspace/admin/reports/v1/appendix/activity/drive) (checked 2027-01-01) — edition coverage, sharing changes and app content access.
- Repository: [analyst resources](../../blue-team-analyst-resources.md), [evidence handling](../../forensics/evidence-handling.md).
