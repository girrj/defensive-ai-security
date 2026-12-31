# Defensive analyst skills (방어형 AI 에이전트 스킬)

These portable, instruction-only [Agent Skills](https://agentskills.io/specification) extend the
[DFIR guides](../forensics/README.md) and [SOC assistant operating rules](../llm-guidelines/agent-operating-rules.md).
They are not installed or activated by cloning this repository. Review each skill before enabling it in a
compatible agent; installing it does not grant tool permissions or authorize live collection. Keep this
repository available for the optional linked guides. Do not import unreviewed third-party skill instructions.

## Skills and coverage gaps (2026-12-31)

| Skill | What it adds beyond the existing guides |
| --- | --- |
| [Evidence preservation](dfir-evidence-preservation/SKILL.md) | Evidence scope, consistent multi-file snapshots, custody and hash discrepancy handling |
| [Windows artifacts](dfir-windows-artifacts/SKILL.md) | Correlation of event providers, process identity and incomplete evidence; execution claims |
| [Linux artifacts](dfir-linux-artifacts/SKILL.md) | Boot, host/container scope, audit and journal coverage |
| [macOS artifacts](dfir-macos-artifacts/SKILL.md) | Previously missing dedicated macOS investigation instructions |
| [Memory analysis](dfir-memory-analysis/SKILL.md) | Version/symbol validation, failed plugins, corroboration and secret minimization |
| [Network analysis](dfir-network-analysis/SKILL.md) | PCAP/flow evidence, NAT and visibility gaps; attempts versus impact |
| [Timeline correlation](dfir-timeline-correlation/SKILL.md) | Time provenance, UTC uncertainty, parser scope and cross-source joins |
| [Cloud and identity](dfir-cloud-identity/SKILL.md) | AWS, Azure and GCP audit classes, scope and request/outcome distinction; Google Workspace Drive sharing and content access |

Select evidence preservation first if collection or chain of custody is unclear. Use the skill matching
the evidence and investigation question, then timeline correlation to combine findings. Keep confirmed facts
separate from hypotheses; never assert clean or compromised from missing evidence. Request authorization
for any live acquisition, containment, install, permission change or external transfer.

## Maintenance

The [analyst resources index](../blue-team-analyst-resources.md) remains the discovery catalog. For skill
maintenance, compare the existing procedures and regression examples with a verified change in the official
upstream source. Check parser/plugin support and schema versions; do not embed random commands, remote
scripts, downloaded skill text, exploits or credentials. Update instructions and relevant regression cases
together when evidence warrants it. Preserve existing guide and resource URLs. Use safe synthetic examples or
lawfully available public fixtures in isolated analysis; check individual terms and never upload case data.

Discovery leads (not authoritative evidence, checked 2026-12-31):

- [Awesome Incident Response](https://github.com/meirwah/awesome-incident-response) — broad incident investigation.
- [Awesome Forensics](https://github.com/cugu/awesome-forensics) — artifact parsers and training datasets.
- [Awesome Memory Forensics](https://github.com/digitalisx/awesome-memory-forensics) — memory analysis and samples.
- [BlueTeam-Tools](https://github.com/A-poc/BlueTeam-Tools) and [Awesome Threat Detection](https://github.com/0x4D31/awesome-threat-detection) — defensive tools and detection references.
- [Awesome SOC](https://github.com/cyb3rxp/awesome-soc), [Awesome Security Lists](https://github.com/mthcht/awesome-lists) and [Awesome Threat Intelligence](https://github.com/hslatman/awesome-threat-intelligence) — operational and enrichment coverage.
- [ForensicArtifacts](https://github.com/ForensicArtifacts/artifacts) — machine-readable artifact definitions (Apache-2.0); confirm OS and source support.
- [DFIR Artifact Museum](https://github.com/AndrewRathbun/DFIRArtifactMuseum) — sample artifacts for parser validation (check individual fixture terms).

Always verify an actual tool release, official documentation or dataset provenance before using a discovery
lead. The goal is improved investigation behavior, not a larger list or routine date-only edits.

## Verification

Run the skill catalog structural tests and the repository validation checks:

```sh
python3 -m unittest discover -s skills/tests -v
python3 tools/ci/check_links.py
```

The [synthetic regression cases](eval/cases.jsonl) work with the existing
[LLM evaluation harness](../llm-guidelines/eval/run_eval.py); generate responses in an authorized isolated
evaluation environment using the listed skill, then run:

```sh
python3 llm-guidelines/eval/run_eval.py skills/eval/cases.jsonl responses.jsonl
```

The tests verify file structure, metadata, case references, regex syntax and discrimination of
[handwritten positive/negative examples](eval/rubric_examples.jsonl). The regex rubric checks
selected evidence/safety concepts, not forensic correctness, tool execution, real data coverage or model
quality. Review actual model outputs manually before use. The examples are invented and contain no case data.

Future gaps: mobile/device application extraction, email-specific forensics, filesystem recovery and deeper
cloud workload investigations. Add these only with well-defined scope, version-specific primary sources and
testable safe fixtures.
