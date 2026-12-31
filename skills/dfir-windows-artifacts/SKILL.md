---
name: dfir-windows-artifacts
description: "Investigate Windows execution, persistence, authentication and lateral movement from authorized EVTX, registry, filesystem artifacts or EDR exports (윈도우 포렌식). Use when reconstructing a suspicious process or host timeline."
license: MIT
---

# Windows artifact triage (윈도우 포렌식)

## Inputs and boundaries
- Expect protected working copies or scoped read-only exports; confirm OS build, host, clock, event providers, export window and collection completeness.
- Do not query a live endpoint or collect secrets without approval. Never open a suspect executable to see what it does. Preserve evidence before containment.

## Workflow
1. Establish scope from the case alert, relevant host and identity, with a time range. Record whether Security, Sysmon, PowerShell and EDR telemetry were configured and retained; logs from another host or forwarding path are not interchangeable.
2. For execution, use Security process creation events (4688 where enabled) or Sysmon ProcessCreate, with process/parent identifiers, times and paths. Inspect whether command-line logging was enabled; an empty command line is not evidence of an empty invocation. Join on process GUID when present, otherwise host/boot/time as well as PID; avoid recycled PID collisions.
3. For authentication and lateral movement, correlate logon and network records by host/account/session and time. Record logon type and result. For persistence, inspect relevant services, tasks, Run keys and startup artifacts on the copy. Distinguish creation/configuration from actual execution.
4. Check filesystem artifacts such as Prefetch, Amcache, shortcut/jump lists and registry timestamps only when the parser and OS version support them. Presence of Amcache or a filename alone does not prove execution; a missing Prefetch entry is not proof it never ran.
5. Cross-check the hypothesis with an independent artifact or log source, consider benign administration and software updates, and label evidence gaps. Quote only necessary redacted fields.

## Output
Return a timeline with evidence ID, record ID or artifact location, event time, host/identity, observed action, confidence and corroboration. Separate confirmed facts, hypotheses, alternative explanations and recommended next read-only queries.

## Sources (checked 2026-12-31)
- [Microsoft event 4688](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688) — verify event version and fields before parsing.
- [ForensicArtifacts definitions](https://github.com/ForensicArtifacts/artifacts) — versioned artifact discovery; definitions do not establish interpretation by themselves.
- [Dissect target-query](https://docs.dissect.tools/en/latest/tools/target-query.html) — supported parsers for offline evidence; verify plugin availability and input format first.
- Repository: [Windows artifacts](../../forensics/windows-artifacts.md), [evidence handling](../../forensics/evidence-handling.md).
