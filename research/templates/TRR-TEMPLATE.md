# Technique Name

## Metadata

| Key | Value |
| --- | --- |
| ID | TRR00000A |
| External IDs | [T0000] |
| Tactics | Collection |
| Platforms | ServiceNow |
| Contributors | Contributor Name |

### Scope Statement

Optional section: state exact product/platform scope, exclusions, and how this
TRR relates to external framework entries. Delete if unnecessary.

## Technique Overview

Plain-language summary of what the technique is, why adversaries use it on
this product, and what objective it achieves. Avoid tool names, step-by-step
commands, and threat-actor tracking. Wrap lines at 80 characters.

## Technical Background

Foundational product architecture, APIs, security boundaries (ACLs, RBAC,
authentication), and native telemetry mechanisms common across procedures. Do
not include detection queries or response playbooks.

## Procedures

| ID | Title | Tactic |
| --- | --- | --- |
| TRR00000A.SNOW.A | First Canonical Procedure | Collection |

### Procedure A: First Canonical Procedure (`TRR00000A.SNOW.A`)

Narrative explanation of prerequisites, execution mechanics, and observed
telemetry for this distinct execution path. Note any candidate variants or tools
that collapsed into this procedure because they share the same essential
operations and telemetry.

#### Detection Data Model

![DDM for TRR00000A.SNOW.A](ddms/trr00000a_snow_a.png)

Short summary explaining what the DDM represents, calling out immutable
chokepoints, telemetry sources, and observability gaps. Source JSON:
[`ddms/trr00000a_snow_a.json`][ddm-a].

## Available Emulation Tests

| ID | Link |
| --- | --- |
| TRR00000A.SNOW.A | [ART T0000][art-t0000] |

## References

- [MITRE ATT&CK T0000][T0000]

[T0000]: https://attack.mitre.org/techniques/T0000/
[ddm-a]: ddms/trr00000a_snow_a.json
[art-t0000]: ../../../atomics/T0000/T0000.yaml
