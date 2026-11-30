# Blue Team Analyst Resources (블루팀 분석 자료)

Tools, field guides, and practice data for investigating security alerts. For LLM and agent security, see the [AI defense tools directory](ai-security/defensive-tools.md).

## SOC triage and log analysis (보안관제 초동 분석·로그 분석)

| Resource | When to use it |
| --- | --- |
| [lnav](https://lnav.org/) · BSD-2-Clause | Review exported web or system logs in one terminal view when triaging an alert (경보 초동 분석). Filter around the alert time and inspect nearby events. Files that match no [log format](https://docs.lnav.org/en/latest/formats.html) open as plain text. |
| [DuckDB](https://duckdb.org/docs/stable/data/json/loading_json) · MIT | Use SQL to group and correlate events (이벤트 상관분석) across local NDJSON and [Parquet](https://duckdb.org/docs/stable/data/parquet/overview) exports. Check inferred JSON column types before joining exports, especially for timestamps and host identifiers. |

See the [alert triage standard](soc-operations/alert-triage-standard.md) for deciding which evidence to collect. Sources checked 2026-11-28.

## Detection engineering (탐지 엔지니어링)

| Resource | When to use it |
| --- | --- |
| [OSSEM Data Dictionaries](https://github.com/OTRF/OSSEM-DD) · [MIT](https://github.com/OTRF/OSSEM-DD/blob/main/LICENSE) | Look up what a source event's fields mean (이벤트 필드 정의) before mapping them to a SIEM schema or reviewing a detection rule. The dictionaries cover selected sources, including Windows, AWS, and Zeek. Compare the documented fields with a sample from your own collector before relying on the mapping. |

See the [detection engineering lifecycle](soc-operations/detection-engineering-lifecycle.md) for testing rules against representative logs. Sources checked 2026-11-30.

## Digital forensics and incident response (디지털 포렌식·침해사고 대응)

| Resource | When to use it |
| --- | --- |
| [Dissect](https://github.com/fox-it/dissect) · AGPL-3.0 | Extract a specific artifact from a disk image. Its [query tool](https://docs.dissect.tools/en/latest/tools/target-query.html) can emit structured records for filtering or comparison across hosts. |
| [Hayabusa](https://yamato-security.github.io/hayabusa/commands/dfir-timeline/) · [AGPL-3.0](https://yamato-security.github.io/hayabusa/overview/licenses/) | Triage exported Windows event logs (이벤트 로그 초동 분석) by applying detection rules and reviewing matches in a timeline. Coverage depends on the exported channels and selected rules. Check for gaps when channels were combined into one export. Source checked 2026-11-30. |
| [Plaso](https://github.com/log2timeline/plaso) · Apache-2.0 | Build a timeline (타임라인) from timestamps scattered across logs, browser history, and filesystem artifacts. Check the [supported formats](https://plaso.readthedocs.io/en/latest/) when choosing evidence sources. |
| [Timesketch](https://github.com/google/timesketch) · Apache-2.0 | Investigate a timeline with another analyst. [Import](https://timesketch.org/guides/user/upload-data/) a Plaso timeline or timestamped CSV or JSONL records, then search and annotate events around the alert. |
| [NIST CFReDS](https://cfreds.nist.gov/) · Reference datasets | Choose a documented forensic image (포렌식 이미지) and compare your findings with its case notes. The [project description](https://www.nist.gov/programs-projects/computer-forensic-reference-data-sets) explains how the collections support training and tool testing. Check the selected dataset for its terms. |

Repository guides cover [Windows artifacts](forensics/windows-artifacts.md) and [evidence handling](forensics/evidence-handling.md). Other sources checked 2026-11-28.

## Network traffic analysis (네트워크 트래픽 분석)

| Resource | When to use it |
| --- | --- |
| [Arkime](https://github.com/arkime/arkime) · Apache-2.0 | Index packet captures (패킷 캡처) and locate sessions by host and time. Start with an alert's time window, then inspect the packets for the matching conversation. |
| [Wireshark User’s Guide](https://www.wireshark.org/docs/wsug_html_chunked/) · Field reference | Use display filters and stream inspection when an alert raises a protocol question, such as which DNS response followed a particular query. |
| [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures) · Practice data | Pick a documented protocol capture, such as DNS. Trace a request and its response to practice interpreting protocol fields before applying the same method to case evidence. |

For hunts over Zeek logs, see the [network hunting guide](ndr/README.md). Sources checked 2026-11-28.

## Cloud and Kubernetes security posture (클라우드·쿠버네티스 보안 설정 점검)

| Resource | When to use it |
| --- | --- |
| [Prowler CLI for AWS](https://docs.prowler.com/user-guide/providers/aws/getting-started-aws#prowler-cli) · [Apache-2.0](https://github.com/prowler-cloud/prowler/blob/master/LICENSE) | Review AWS account settings against security checks (클라우드 설정 점검) and route findings to service owners. Scan coverage depends on what the AWS role can read. |
| [Kubescape](https://kubescape.io/docs/scanning/) · [Apache-2.0](https://github.com/kubescape/kubescape/blob/master/LICENSE) | Check workload settings and elevated permissions (쿠버네티스 권한 점검) when establishing a cluster baseline. The CLI scans the active Kubernetes context by default, so confirm the context before comparing results. |

See the [cloud access-key incident case](threat-intel/korea-incidents/cases/12-tving-access-key.md#lessons-for-soc-and-cert) for an example of investigating suspicious API activity. Sources checked 2026-11-29.
