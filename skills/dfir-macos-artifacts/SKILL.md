---
name: dfir-macos-artifacts
description: "Investigate macOS endpoint evidence such as Unified Logs, launch agents, application downloads, quarantine and browser database artifacts (맥OS 포렌식). Use on provided exports or supported disk-image copies."
license: MIT
---

# macOS artifact triage (macOS 포렌식)

## Inputs and boundaries
- Confirm macOS release/build, architecture, case scope, collection method and timezone. Work on copies of supported disk images or approved artifact exports, including separately collected Unified Logs.
- Do not bypass FileVault, TCC, SIP or Full Disk Access protections, access Keychain secrets, or elevate to inspect personal data. Request a scoped export from an authorized operator if an artifact is inaccessible.

## Workflow
1. Establish time range and evidence coverage. Record which user profiles, APFS volumes, snapshots and log archives were available; don't search unrelated users.
2. For suspicious downloads, correlate quarantine and browser download metadata with file identifiers/paths and time, then check execution using available process/EDR or Unified Log evidence. Quarantine metadata can indicate acquisition, not proof that the application executed.
3. Inspect copied LaunchAgent/LaunchDaemon property lists for configured executable, arguments and timestamps without loading them. A plist is a configuration artifact; verify launch activity separately.
4. Analyze relevant exported Unified Logs by subsystem, process, timestamp and predicate; note redaction or disabled retention. For application SQLite artifacts, preserve the corresponding DB/WAL from a consistent snapshot and inspect a copy with a supported parser.
5. Use a compatible mac_apt version only when its documentation confirms the source and plugin; record version, warnings and unprocessed data. Cross-check suspicious findings with a second independent source and consider signed/approved updates.

## Output
Return evidence-linked download, persistence and execution observations; unsupported artifacts, redaction, collection window and alternative explanations; prioritized next approved artifact.

## Sources (checked 2026-12-31)
- [Apple Console guide](https://support.apple.com/guide/console/view-log-messages-cnsl1012/mac) — log inspection, filtering and access constraints.
- [mac_apt](https://github.com/ydkhatri/mac_apt) — offline macOS artifact parsing; verify plugin and image support.
- [SQLite WAL](https://sqlite.org/wal.html) — consistent database/WAL preservation.
- Repository: [evidence handling](../../forensics/evidence-handling.md), [analyst resources](../../blue-team-analyst-resources.md).
