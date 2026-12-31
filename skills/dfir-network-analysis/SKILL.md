---
name: dfir-network-analysis
description: "Investigate authorized PCAP, Zeek, Suricata, firewall, proxy or NDR evidence for connection direction, suspicious traffic and visibility gaps (네트워크 포렌식). Use for network incident reconstruction and log coverage checks."
license: MIT
---

# Network evidence triage (네트워크 포렌식)

## Inputs and boundaries
- Accept scoped, authorized packet captures or log exports. Confirm sensor vantage point, timestamp basis, time window, NAT/proxy path, interface capture policy and known gaps. Payloads can carry credentials or personal data; do not export them or replay captured packets to a network.
- Only analyze evidence in place or on a verified working copy; no active scanning, traffic generation, firewall changes or live capture without approval.

## Workflow
1. Record sensor, capture length, packet loss/missed bytes, truncation, timestamps and source configuration. Confirm that expected event/detection and audit channels are separately covered. An alive device or incoming audit logs do not establish that detection logs arrive.
2. On a copy, identify conversations by five-tuple, protocol, time and sensor. For Zeek, use `uid` where available to correlate conn.log, DNS and other protocol logs; do not assume uid is globally unique across sensors. Distinguish connection originator/responder from organizational inbound/outbound.
3. Validate alert source, rule/version, relevant packet or event reference, NAT mapping and bidirectional visibility. Separate attempted connection, established flow, application response and confirmed impact.
4. Compare alert with protocol metadata and independent endpoint, server, DNS or proxy evidence. TLS or missing payload limits the conclusion. Large byte counts alone do not establish exfiltration; a blocked flow or scanner alert does not prove compromise.
5. Explicitly report capture/ingestion blind spots including stale windows, missing event types, query caps, parsing failure or unknown filters. A zero count is meaningful only for successfully queried and verified scope; do not label missing telemetry normal.

## Output
Provide a timeline of source-to-destination observations, sensor/record references, traffic direction and NAT assumptions, evidence-backed findings, unknown visibility, confidence and next scoped query. Recommend containment only for human review.

## Sources (checked 2026-12-31)
- [Zeek conn.log guide](https://docs.zeek.org/en/current/reference/logs/conn.html) — connection-level fields and originator/responder semantics.
- Repository: [NDR guide](../../ndr/README.md), [evidence handling](../../forensics/evidence-handling.md), [analyst resources](../../blue-team-analyst-resources.md).
