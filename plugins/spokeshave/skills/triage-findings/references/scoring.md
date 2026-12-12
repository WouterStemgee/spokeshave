# Scoring Impact and Exploitability

Each label is one of `INFORMATION`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.

Spokeshave derives the severity from the two labels: the lower of them, raised one level when both
are at least `HIGH`, capped at `CRITICAL`. A secret stays `critical` whatever the labels say.

Score the finding as it is in this repository, not the weakness in general.

## Security

Think in CVSS 4.0 base metrics. Without context, assume the system is public-facing and
business-critical.

**Exploitability: how easily an attacker reaches and triggers the weakness**

| Label | Typical situation |
|---|---|
| `CRITICAL` | Reachable over the network, no privileges, no user interaction, no special conditions (AV:N, PR:N, UI:N, AT:N). |
| `HIGH` | Reachable over the network, but needs a low-privilege account or a user's action (PR:L or UI:P). |
| `MEDIUM` | Needs local or adjacent access, high privileges, or conditions the attacker does not control (AV:L/A, PR:H, AT:P). |
| `LOW` | Needs physical access, or several unlikely conditions at once. |
| `INFORMATION` | Not reachable by an attacker: dead code, test-only code, build scripts, developer tooling. |

**Impact: what an attacker gains when it works**

| Label | Typical situation |
|---|---|
| `CRITICAL` | Full control of the system or of systems behind it: code execution, a working credential, all data (VC:H/VI:H/VA:H, or SC/SI/SA:H). |
| `HIGH` | Reading or changing sensitive data, or taking the service down. |
| `MEDIUM` | Limited data exposure or modification, or degraded service. |
| `LOW` | Minor information disclosure with little use to an attacker. |
| `INFORMATION` | No security impact: a best-practice deviation only. |

## Reliability

**Exploitability: how likely the defect is to trigger in production**

| Label | Typical situation |
|---|---|
| `CRITICAL` | On every run of a common path. |
| `HIGH` | Often: under normal load or common input. |
| `MEDIUM` | Under specific but realistic conditions (concurrency, a full disk, a slow dependency). |
| `LOW` | In rare edge cases only. |
| `INFORMATION` | Practically never: unreachable or guarded elsewhere. |

**Impact: what happens when it triggers**

| Label | Typical situation |
|---|---|
| `CRITICAL` | Data loss or corruption, or an outage. |
| `HIGH` | A crashed component or failed requests that users notice. |
| `MEDIUM` | Degraded behaviour with a workaround. |
| `LOW` | A minor or cosmetic problem. |
| `INFORMATION` | No visible effect. |
