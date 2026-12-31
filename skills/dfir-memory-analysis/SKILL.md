---
name: dfir-memory-analysis
description: "Triage authorized acquired memory images using compatible Volatility 3 plugins (메모리 포렌식). Use for suspected fileless activity, process anomalies, injected memory or network context, not for credential extraction."
license: MIT
---

# Memory image triage (메모리 포렌식)

## Inputs and boundaries
- Require an already-acquired, hashed memory image or a separately approved acquisition plan. Memory can contain secrets and personal records; keep it in the approved offline analysis environment.
- Do not dump credentials, load recovered modules, execute payloads, or transmit memory data/symbol requests containing case identifiers to external services. Human approval is required for live acquisition, installs or new network access.

## Workflow
1. Verify the working copy hash; record capture method, OS/build/kernel, acquisition time, tool and plugin versions. Check the installed Volatility 3 help for available plugins; symbols must match the target OS/kernel. If needed, use approved pre-fetched symbols rather than unapproved network retrieval.
2. For a supported Windows image, start with version-confirmed `windows.info`, `windows.pslist`, `windows.pstree` and an available scan-based process listing. Compare lists and creation/exit times; differences can represent exited processes or acquisition artifacts, not necessarily hiding.
3. Correlate available command-line, network, module and suspicious-memory metadata to the same PID, process start time and image. Plugin names and fields vary by version. For Linux use the supported kernel symbols and installed Linux plugin set. Never assume a Windows plugin applies to Linux or macOS.
4. Treat executable private memory, unusual parentage, orphaned sockets or suspicious paths as leads, not standalone proof. Consider JIT runtimes, legitimate instrumentation and stale allocations. Use disk/EDR/log evidence to corroborate.
5. If symbol loading fails, plugin output is partial, or an image is truncated, mark the relevant conclusion unknown. Avoid reporting zero findings from a failed plugin.

## Output
Report source/hash and coverage, plugin name/version, process identity and artifact locations, observed facts, competing hypotheses, confidence, and the next independent evidence source. Do not include secret values.

## Sources (checked 2026-12-31)
- [Volatility 3 Windows tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html) — tool does not acquire memory; plugin and symbol setup varies by target and version.
- Repository: [memory-forensics guide](../../forensics/memory-forensics.md) (verify command compatibility against installed release), [evidence handling](../../forensics/evidence-handling.md).
