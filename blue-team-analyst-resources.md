# Blue Team Analyst Resources (블루팀 분석 자료)

Tools, field guides, and practice data for investigating security alerts. For LLM and agent security, see the [AI defense tools directory](ai-security/defensive-tools.md).

## SOC triage and log analysis (보안관제 초동 분석·로그 분석)

| Resource | When to use it |
| --- | --- |
| [lnav](https://lnav.org/) · BSD-2-Clause | Review exported web or system logs in one terminal view when triaging an alert (경보 초동 분석). Filter around the alert time and inspect nearby events. Files that match no [log format](https://docs.lnav.org/en/latest/formats.html) open as plain text. |
| [DuckDB](https://duckdb.org/docs/stable/data/json/loading_json) · MIT | Use SQL to group and correlate events (이벤트 상관분석) across local NDJSON and [Parquet](https://duckdb.org/docs/stable/data/parquet/overview) exports. Check inferred JSON column types before joining exports, especially for timestamps and host identifiers. |
| [Windows Event Forwarding (WEF)](https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/use-windows-event-forwarding-to-assist-in-intrusion-detection) · Official documentation | When a Windows event is missing from the collector, check the subscription filter and the endpoint's forwarding status (이벤트 전달 상태). If the endpoint was disconnected and its local log rolled over, the collector can miss those records without reporting a gap. Source checked 2026-12-30. |

See the [alert triage standard](soc-operations/alert-triage-standard.md) for deciding which evidence to collect. Other sources checked 2026-11-28.

## Detection engineering (탐지 엔지니어링)

| Resource | When to use it |
| --- | --- |
| [OSSEM Data Dictionaries](https://github.com/OTRF/OSSEM-DD) · [MIT](https://github.com/OTRF/OSSEM-DD/blob/main/LICENSE) | Look up what a source event's fields mean (이벤트 필드 정의) before mapping them to a SIEM schema or reviewing a detection rule. The dictionaries cover selected sources, including Windows, AWS, and Zeek. Compare the documented fields with a sample from your own collector before relying on the mapping. |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) · DRL 1.1 | Start with a behavior you want to detect. Compare the rule's log source (로그 소스), selection criteria, and known false positives with events from your collector before adapting it. |
| [Splunk Security Content](https://github.com/splunk/security_content) · Detection library | For an SPL detection, check its required data and field mappings (필드 매핑), then use the linked test data when available to validate the search in your environment. |

See the [detection engineering lifecycle](soc-operations/detection-engineering-lifecycle.md) for testing rules against representative logs. Sources checked 2026-11-30.

## Security event normalization (보안 이벤트 정규화)

| Resource | When to use it |
| --- | --- |
| [Open Cybersecurity Schema Framework (OCSF)](https://schema.ocsf.io/) · [Apache-2.0](https://github.com/ocsf/ocsf-schema/blob/main/LICENSE) | Review an event mapping (이벤트 필드 매핑) when onboarding a new source. For sign-in records, use the Authentication class as a reference for the fields and values to compare across sources. Match the schema version used by your pipeline and verify the mapped fields against raw records. |
| [Microsoft Sentinel ASIM parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-about-parsers) · Official documentation | Use the unifying DNS parser to search normalized DNS events (DNS 로그 통합 조회) across sources in one Sentinel query. Confirm that the expected sources have [supported parsers](https://learn.microsoft.com/en-us/azure/sentinel/normalization-parsers-list) and are included in your workspace before drawing conclusions from an empty result. |
| [Elastic Common Schema (ECS)](https://www.elastic.co/docs/reference/ecs) · [Apache-2.0](https://github.com/elastic/ecs/blob/main/LICENSE.txt) | Check how Elasticsearch integrations map sign-in events before writing a failed-login search (로그인 실패 탐지). Use [`event.category`](https://www.elastic.co/docs/reference/ecs/ecs-allowed-values-event-category) to identify authentication events and [`event.outcome`](https://www.elastic.co/docs/reference/ecs/ecs-event#field-event-outcome) to compare results. Some records omit the outcome, and producers can report different outcomes for the same transaction. Check raw events from each integration before counting failures. Source checked 2026-12-07. |

See the [detection engineering lifecycle](soc-operations/detection-engineering-lifecycle.md) for validating mappings against representative events. Sources checked 2026-12-04.

## Threat hunting (위협 헌팅)

| Resource | When to use it |
| --- | --- |
| [MITRE Cyber Analytics Repository](https://car.mitre.org/) · Analytics reference | Turn an ATT&CK technique into a hunting hypothesis (헌팅 가설). Use the analytic's data requirements and pseudocode to decide which observations would support the hypothesis in your environment. |
| [Microsoft Sentinel Hunting Queries](https://github.com/Azure/Azure-Sentinel/tree/master/Hunting%20Queries) · KQL collection | Choose a query for a data source your workspace collects. Check the required tables, then narrow the search by time, account, or host to investigate the scope of an alert. |

Sources checked 2026-11-30.

## Threat indicator triage (침해지표 검증)

| Resource | When to use it |
| --- | --- |
| [MISP Warning Lists](https://www.misp-project.org/warninglists/) · [CC0-1.0 with list-specific exceptions](https://github.com/MISP/misp-warninglists#license) | During a feed-driven alert, check whether the reported IP address or domain is a public resolver or belongs to shared infrastructure (공유 인프라). Corroborate a match with local activity before suppressing an alert. In MISP, results depend on which lists are enabled. |
| [FIRST CTI source evaluation guide](https://www.first.org/global/sigs/cti/curriculum/source-evaluation) · Training reference | When a feed reports a new indicator, rate the source's track record and the credibility of the specific claim separately (출처 신뢰도·정보 신빙성). Record when the evidence is too thin to assign either rating. Look for independent corroboration before marking the claim confirmed. |

See the [public incident indicators](threat-intel/korea-incidents/iocs/) for examples of tracing indicators to the advisories that reported them. Sources checked 2026-12-05.

## Endpoint investigation (엔드포인트 조사)

| Resource | When to use it |
| --- | --- |
| [osquery interactive shell](https://osquery.readthedocs.io/en/stable/introduction/using-osqueryi/) · [Apache-2.0 or GPL-2.0-only](https://github.com/osquery/osquery/blob/master/LICENSE) | Query the current state of a host (호스트 현재 상태) with SQL during triage. For example, match a listening port to its running process. Some tables return fewer results with limited privileges. Use retained endpoint logs to reconstruct earlier activity. |
| [Windows Sysmon event reference](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) · Official documentation | Use the process GUID to link a Windows process creation event with its network connection events (프로세스·네트워크 이벤트 상관분석). Network connection logging is disabled by default. Check the host's configuration and collected logs before interpreting a missing event. |
| [Sysmon for Linux](https://github.com/microsoft/Sysmon-Linux) · [MIT with GPL-2.0 eBPF programs](https://github.com/microsoft/Sysmon-Linux#license) | During Linux host triage, review process activity and network connections (프로세스·네트워크 활동) around the alert time. Check the deployed event filters and syslog message size limits if expected records or fields are missing. Source checked 2026-12-27. |
| [Red Hat Enterprise Linux 9 Audit log reference](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/epub/security_hardening/understanding-audit-log-files_auditing-the-system) · Official documentation | After an alert on a monitored file (파일 접근 감사), pair the host’s `SYSCALL` and `PATH` records by timestamp and serial number. Use them to identify the target file, the original login ID (`auid`) when recorded, and whether the operation succeeded. Check which audit rules were active at the time and whether rotated logs were retained. Source checked 2026-12-11. |
| [Microsoft Defender Antivirus event reference](https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus#event-id-1116) · Official documentation | After a malware detection (악성코드 탐지), check the Windows Defender Operational log for event 1116 and review any follow-up action in event 1117 or action failure in 1118 (조치 결과). Read the recorded action because 1117 can report an allow decision. Confirm collection and retention for this channel if the follow-up is missing. Source checked 2026-12-13. |
| [systemd journal verification reference](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html) · Official documentation | When checking acquired Linux journal files, use `--verify` on a working copy to test internal consistency (파일 구조 검증). Checking authenticity requires files created with Forward Secure Sealing and the corresponding verification key. Check [journal storage and retention](https://www.freedesktop.org/software/systemd/man/latest/journald.conf.html) separately to determine which boots and time windows the collection covers. Source checked 2027-01-02. |

See the [EDR operations guide](edr/README.md#2-triaging-an-edr-alert) for the wider alert investigation and the [Linux artifacts guide](forensics/linux-artifacts.md) for other host evidence. Other sources checked 2026-12-02.


## Incident response coordination (침해사고 대응·협업)

| Resource | When to use it |
| --- | --- |
| [DFIR-IRIS](https://github.com/dfir-iris/iris-web) · LGPL-3.0 | During a multi-analyst investigation, keep evidence references, indicators, and timeline events together in a shared case record (사건 기록) for the next responder. |
| [Incident Response Methodologies](https://github.com/certsocietegenerale/IRM) · Response guides | Use the incident-specific action sheets (사고별 대응 절차) to review a team playbook before an exercise. Compare their collection and containment steps with the people and systems available to your team. |

Sources checked 2026-11-30.

## Digital forensics and incident response (디지털 포렌식·침해사고 대응)

| Resource | When to use it |
| --- | --- |
| [Dissect](https://github.com/fox-it/dissect) · AGPL-3.0 | Extract a specific artifact from a disk image. Its [query tool](https://docs.dissect.tools/en/latest/tools/target-query.html) can emit structured records for filtering or comparison across hosts. |
| [Hayabusa](https://yamato-security.github.io/hayabusa/commands/dfir-timeline/) · [AGPL-3.0](https://yamato-security.github.io/hayabusa/overview/licenses/) | Triage exported Windows event logs (이벤트 로그 초동 분석) by applying detection rules and reviewing matches in a timeline. Coverage depends on the exported channels and selected rules. Check for gaps when channels were combined into one export. Source checked 2026-11-30. |
| [mac_apt](https://github.com/ydkhatri/mac_apt) · [MIT](https://github.com/ydkhatri/mac_apt/blob/master/LICENSE.txt) | Review Safari download records and file quarantine metadata (파일 격리 기록) from a supported macOS disk image after a suspicious download. Check that the image and relevant artifacts are supported. Unified logs are exported for separate processing. Source checked 2026-12-01. |
| [Plaso](https://github.com/log2timeline/plaso) · [Apache-2.0](https://raw.githubusercontent.com/log2timeline/plaso/main/LICENSE) | Build a forensic timeline (포렌식 타임라인) from a disk image or collected files. The [parser preset](https://plaso.readthedocs.io/en/stable/sources/user/Using-log2timeline.html) controls which artifact formats are processed. Verify the preset covers the evidence you expect before treating missing events as meaningful. Source checked 2026-12-03. |
| [SQLite write-ahead log documentation](https://sqlite.org/wal.html) · Official documentation | When collecting an application database in WAL mode, preserve it with its matching `-wal` file from the same snapshot (증거 스냅샷). Committed records can remain in the WAL until checkpointing, so a database file collected alone may be incomplete. Examine a working copy to protect the preserved evidence. Source checked 2026-12-27. |
| [Timesketch](https://github.com/google/timesketch) · [Apache-2.0](https://github.com/google/timesketch/blob/master/LICENSE) | Compare and annotate timelines from several sources in a shared investigation (타임라인 공동 분석). [Import a Plaso timeline](https://timesketch.org/guides/user/upload-data/) or [map CSV or JSONL fields](https://timesketch.org/guides/user/import-from-json-csv/) to an event message, date-time, and timestamp type. The [deployment](https://timesketch.org/guides/admin/install/) includes OpenSearch and PostgreSQL. Starting with [Timesketch 20261014](https://github.com/google/timesketch/releases/tag/20261014), `.plaso` files created with Plaso versions older than `20260720` fail to import (타임라인 가져오기 실패). Rebuild the timeline from the preserved evidence with a compatible Plaso version. Source checked 2026-12-09. |
| [Velociraptor offline collectors](https://docs.velociraptor.app/docs/file_collection/bulk/#bulk-file-collection-using-offline-collectors) · [AGPL-3.0](https://github.com/Velocidex/velociraptor/blob/master/LICENSE) | Use a preconfigured collector for targeted evidence acquisition (선별 증거 수집) when a Velociraptor client cannot be installed on the endpoint. The collector is limited to its configured artifacts. Check that the artifact list covers the evidence required for the investigation. Source checked 2026-12-03. |
| [Unix-like Artifacts Collector (UAC)](https://tclahr.github.io/uac-docs/) · [Apache-2.0](https://raw.githubusercontent.com/tclahr/uac/main/LICENSE) | Use a [collection profile](https://tclahr.github.io/uac-docs/profiles/) for one-time evidence collection (초동 증거 수집) on a Linux or macOS host. Select a profile that captures the process data, logs, and configuration files relevant to the case. On macOS, some artifacts require Full Disk Access. Source checked 2026-12-08. |
| [NIST CFReDS](https://cfreds.nist.gov/) · Reference datasets | Choose a documented forensic image (포렌식 이미지) and compare your findings with its case notes. The [project description](https://www.nist.gov/programs-projects/computer-forensic-reference-data-sets) explains how the collections support training and tool testing. Check the selected dataset for its terms. |

Repository guides cover [Windows artifacts](forensics/windows-artifacts.md) and [evidence handling](forensics/evidence-handling.md). Other sources checked 2026-11-28.

## Network traffic analysis (네트워크 트래픽 분석)

| Resource | When to use it |
| --- | --- |
| [Arkime](https://github.com/arkime/arkime) · Apache-2.0 | Index packet captures (패킷 캡처) and locate sessions by host and time. Start with an alert's time window, then inspect the packets for the matching conversation. |
| [Wireshark User’s Guide](https://www.wireshark.org/docs/wsug_html_chunked/) · Field reference | Use display filters and stream inspection when an alert raises a protocol question, such as which DNS response followed a particular query. |
| [Wireshark Sample Captures](https://wiki.wireshark.org/SampleCaptures) · Practice data | Pick a documented protocol capture, such as DNS. Trace a request and its response to practice interpreting protocol fields before applying the same method to case evidence. |
| [Community ID flow hashing](https://github.com/corelight/community-id-spec#community-id-flow-hashing) · [BSD-3-Clause](https://github.com/corelight/community-id-spec/blob/master/COPYING) | After a Suricata alert, use the flow identifier (네트워크 흐름 식별자) to find the matching Zeek connection record. Enable ID logging in [Suricata](https://docs.suricata.io/en/latest/output/eve/eve-json-output.html#community-flow-id) and [Zeek](https://docs.zeek.org/en/current/scripts/policy/protocols/conn/community-id-logging.zeek.html) with the same seed. Compare timestamps and endpoints because separate connections can reuse the same flow identifier. Source checked 2026-12-12. |
| [Zeek capture loss log](https://docs.zeek.org/en/lts/reference/logs/capture-loss-and-reporter.html) · [BSD-3-Clause](https://raw.githubusercontent.com/zeek/zeek/master/COPYING) | If expected network records are missing, check `capture_loss.log` for the affected sensor and time window (센서 패킷 수집 누락). The [capture loss policy](https://docs.zeek.org/en/lts/scripts/policy/misc/capture-loss.zeek.html) estimates loss from gaps inferred from TCP acknowledgments. Sparse TCP traffic limits the estimate, and the log alone cannot locate where packets were lost. Source checked 2026-12-13. |

For hunts over Zeek logs, see the [network hunting guide](ndr/README.md). Other sources checked 2026-11-28.

## Cloud network flow investigation (클라우드 네트워크 흐름 조사)

| Resource | When to use it |
| --- | --- |
| [AWS VPC Flow Logs record fields](https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html) · Official documentation | When investigating a blocked connection (연결 차단 조사), search by network interface, endpoints, and time, then check the `action` field. Confirm that rejected traffic was in scope and review `log-status` for `SKIPDATA`, which indicates that [records were skipped](https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-limitations.html). |
| [Google Cloud VPC Flow Logs](https://docs.cloud.google.com/vpc/docs/flow-logs) · Official documentation | After an unexpected outbound traffic alert (비정상 아웃바운드 트래픽), use the sampled flow records in Logs Explorer to scope observed peers and ports. Check the logging coverage and filters. Primary packet sampling can miss short-lived or low-volume connections even when secondary sampling keeps every generated record. |
| [Azure Virtual Network Flow Logs](https://learn.microsoft.com/en-us/azure/network-watcher/vnet-flow-logs-overview) · Official documentation | During connection triage (연결 초동 분석), filter records by endpoints, ports, and direction. For a denied flow, check the recorded rule when available. Confirm that the affected workload supports flow logging and was in scope at the time. For older evidence, check whether retained [network security group flow logs](https://learn.microsoft.com/en-us/azure/network-watcher/nsg-flow-logs-migrate) cover the period. Azure retires that legacy log type on 2027-09-30. Source checked 2026-12-29. |

AWS and Google Cloud sources checked 2026-12-28.

## Cloud and Kubernetes security posture (클라우드·쿠버네티스 보안 설정 점검)

| Resource | When to use it |
| --- | --- |
| [Prowler CLI for AWS](https://docs.prowler.com/user-guide/providers/aws/getting-started-aws#prowler-cli) · [Apache-2.0](https://github.com/prowler-cloud/prowler/blob/master/LICENSE) | Review AWS account settings against security checks (클라우드 설정 점검) and route findings to service owners. Scan coverage depends on what the AWS role can read. |
| [Kubescape](https://kubescape.io/docs/scanning/) · [Apache-2.0](https://github.com/kubescape/kubescape/blob/master/LICENSE) | Check workload settings and elevated permissions (쿠버네티스 권한 점검) when establishing a cluster baseline. The CLI scans the active Kubernetes context by default, so confirm the context before comparing results. |

See the [cloud access-key incident case](threat-intel/korea-incidents/cases/12-tving-access-key.md#lessons-for-soc-and-cert) for an example of investigating suspicious API activity. Sources checked 2026-11-29.

## Cloud and identity log investigation (클라우드·인증 로그 조사)

| Resource | When to use it |
| --- | --- |
| [AWS CloudTrail Event history](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/view-cloudtrail-events.html) · Official documentation | After an IAM change alert, search management events (관리 이벤트) to identify who made the change and when. Event history covers 90 days for one account and Region at a time. For data events such as object access, check whether a trail was already collecting them. |
| [Azure Monitor Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log) · Official documentation | After an unexpected [Azure role assignment](https://learn.microsoft.com/en-us/azure/role-based-access-control/change-history-report) (Azure 리소스 역할 할당), filter the subscription Activity Log for the assignment operation and check the caller, scope, and result. Azure retains these management events for 90 days. For data access such as a Key Vault secret read, check whether resource logs were collected. Source checked 2026-12-31. |
| [Microsoft Entra sign-in activity details](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details) · Official documentation | During sign-in triage (로그인 초동 분석), inspect the authentication steps and individual Conditional Access results. Recent authentication details can be incomplete while logs are processed. Check the tenant's [retention window](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) before drawing conclusions from missing events. |
| [Microsoft Entra audit logs](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-audit-logs) · Official documentation | After an unexpected directory role assignment (디렉터리 역할 할당), look for the [role change event](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-audit-activities) and check the initiator, target, and result. For [Privileged Identity Management (PIM)](https://learn.microsoft.com/en-us/entra/id-governance/privileged-identity-management/pim-how-to-use-audit-log), verify whether the activation completed before treating a request as evidence of granted access. Check the [tenant’s audit log retention](https://learn.microsoft.com/en-us/entra/identity/monitoring-health/reference-reports-data-retention) if the event is missing. Source checked 2026-12-14. |
| [Okta System Log](https://help.okta.com/oie/en-us/content/topics/reports/syslog-filters.htm) · Official documentation | Investigate an unexpected application sign-in (앱 로그인 조사) by filtering for single sign-on events and checking the actor, client, and target application. Okta retains these events for 90 days. For older activity, check whether a separate system was [collecting events](https://developer.okta.com/docs/reference/api/system-log/) at the time. Source checked 2026-12-06. |
| [Google Workspace User log events](https://knowledge.workspace.google.com/admin/reports/user-log-events) · Official documentation | Review sign-in activity and account recovery or two-step verification changes (계정 복구·2단계 인증 변경). Repeated attempts in one session can appear as a single entry, and the report generally omits non-browser sign-ins. User log events have a [six-month retention window](https://knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times). Source checked 2026-12-06. |
| [Google Workspace OAuth log events](https://knowledge.workspace.google.com/admin/reports/oauth-log-events) · Official documentation | After an unexpected third-party app grant (외부 앱 권한 부여), check the affected user, OAuth client ID, and scopes on grant or revocation events. API-call events are available only on supported editions. Recent OAuth events can take a few hours to appear, and Google [retains them for six months](https://knowledge.workspace.google.com/admin/reports/data-retention-and-lag-times). Source checked 2026-12-15. |
| [Google Workspace Drive log events](https://knowledge.workspace.google.com/admin/reports/drive-log-events) · Official documentation | After an unexpected file share (파일 외부 공유), search by document ID and review who changed access. Look for Item content accessed events when investigating app activity because a Download or View filter can miss access through a Workspace API. Confirm the file owner's edition supports the relevant audit events. Source checked 2027-01-01. |
| [Google Cloud Audit Logs](https://docs.cloud.google.com/logging/docs/audit) · Official documentation | After an unexpected IAM policy change (IAM 정책 변경 조사), use Admin Activity logs in Logs Explorer to identify the caller and affected resource. For suspected data reads, check whether [Data Access logging](https://docs.cloud.google.com/logging/docs/audit/configure-data-access) was enabled for the service at the time and whether you have permission to view it. Most services leave these logs off by default. Source checked 2026-12-10. |
| [GitHub organization audit log](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization) · Official documentation | After an unexpected team grant (팀 저장소 접근 권한 부여), ask an organization owner to look for [`team.add_repository`](https://docs.github.com/en/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/audit-log-events-for-your-organization#team) and verify the actor, team, repository, and permission. The web log covers up to 180 days. For Git activity such as clones, check [Enterprise Cloud's separate access methods and seven-day retention](https://docs.github.com/en/enterprise-cloud@latest/organizations/keeping-your-organization-secure/managing-security-settings-for-your-organization/reviewing-the-audit-log-for-your-organization#audit-log-data-available-by-access-method). Source checked 2026-12-15. |
| [Kubernetes API auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/) · Official documentation | After an unexpected change to a cluster role binding, use API audit events (쿠버네티스 API 감사 로그) to identify the requesting user, action, and resource. Check the audit policy in effect and which events were retained. The `Metadata` level omits request and response bodies. Source checked 2026-12-12. |

Sources for AWS CloudTrail and Microsoft Entra checked 2026-12-01.
