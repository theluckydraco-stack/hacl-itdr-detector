# hACL ITDR Detector

[![CI](https://github.com/theluckydraco-stack/hacl-itdr-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/theluckydraco-stack/hacl-itdr-detector/actions/workflows/ci.yml)
[![CodeQL](https://github.com/theluckydraco-stack/hacl-itdr-detector/actions/workflows/codeql.yml/badge.svg)](https://github.com/theluckydraco-stack/hacl-itdr-detector/actions/workflows/codeql.yml)

hACL ITDR Detector is a Python-based security tool for detecting suspicious authentication activity and changes to protected IP allow lists.

It identifies potential password-spray attacks, correlates failed logons with successful authentication and account lockouts, and detects successful logons by inactive accounts.

The tool generates alerts, investigation timelines and reports to support security analysis and incident response.

Developed using synthetic Windows Security events and employee records, the project extends the access management work introduced in the [Healthcare Access List Manager (hACL)](https://github.com/theluckydraco-stack/healthcare-access-list-manager).

## Detection Strategies

### Password Spraying

Detects failed logons from the same source IP across multiple accounts within a configurable time window.

The detector correlates authentication events with employee records to identify targeted privileged accounts, unknown identities, successful logons and account lockouts.

**MITRE ATT&CK:** [T1110.003 — Password Spraying](https://attack.mitre.org/techniques/T1110/003/)

### Inactive Account Logons

Detects successful logons by accounts marked as disabled or otherwise inactive in the employee directory. Successful logons involving privileged inactive accounts receive critical severity.

**MITRE ATT&CK:** [T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/) provides context for investigating potential account misuse.

### Allow-List Integrity Monitoring

Compares the current allow list against an approved baseline using SHA-256 hashes and IP address comparisons.

The detector identifies:

- Added or removed IP addresses.
- File modifications that leave the IP entries unchanged.
- Missing, unreadable or invalid files.
- Suspected replacement of the allow list.

Windows file-access events provide additional evidence about the accounts and processes accessing the monitored file.

See the [detection logic](docs/detection-logic.md) and [integrity monitoring](docs/integrity-monitoring.md) documentation for implementation details.

## Supported Windows Security Events

| Event ID | Description | Detection and investigation |
|---|---|---|
| [4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624) | Successful logon | Successful authentication associated with suspected password spraying and inactive account logons. |
| [4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625) | Failed logon | Password-spray detection. |
| [4740](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4740) | Account lockout | Correlation with targeted accounts. |
| [4663](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4663) | Object access | Investigation of access to protected allow-list files. |

The detector processes Windows Security event records in JSONL format, extracting relevant fields such as timestamps, account names, source IP addresses, hostnames, file paths and process names.

Sample events are available in [`data/windows_security_events.jsonl`](data/windows_security_events.jsonl).

For file-access monitoring in a Windows environment, Audit File System and appropriate System Access Control Lists (SACLs) must be configured.

## Detection Rules

The repository includes Sigma rules and Kusto Query Language (KQL) queries for detecting suspicious authentication and file-access activity in security monitoring environments.

| Detection | Sigma | Microsoft Sentinel |
|---|---|---|
| Password spraying | [Rule](detections/sigma/password_spray.yml) | [KQL](detections/kql/password_spray.kql) |
| Protected allow-list modification | [Rule](detections/sigma/allow_list_tampering.yml) | [KQL](detections/kql/allow_list_tampering.kql) |

The rules are experimental and require validation and tuning before deployment.

## Automated Investigation Reporting

The detector generates investigation reports by processing and correlating security events, identity records and allow-list changes.

### How It Works

```mermaid
flowchart TD
    A[Load and validate evidence] --> B[Apply detection logic]
    B --> C{Alerts generated?}
    C -->|Yes| D[Correlate events and enrich findings]
    D --> E[Assign severity, confidence and ATT&CK context]
    E --> F[Select recommended actions]
    F --> G[Generate investigation timeline and report]
    C -->|No| H[Record no detector findings]
    H --> G
```

### Recommended Actions

| Detection | Recommended actions |
|---|---|
| Password spraying | Investigate the source IP, review successful logons and verify MFA outcomes. |
| Inactive account logon | Confirm account status, investigate the session and check for lateral movement. |
| Allow-list modification | Preserve evidence, verify change authorisation and review file-access activity. |

Recommendations are rule-based and selected according to the alert type. Duplicate recommendations are automatically removed.

**Further development:** Context-aware recommendations could distinguish between unsuccessful password spraying and incidents involving successful privileged-account logons, without requiring AI.

### Examples

- [Sample incident report](reports/sample-incident-report.md)
- [Sample investigation timeline](reports/sample-integrity-timeline.md)

## Installation

Requires Python 3.12 or later.

```bash
git clone https://github.com/theluckydraco-stack/hacl-itdr-detector.git
cd hacl-itdr-detector

python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

## Usage

Run the detector using the supplied Windows Security events, employee records and allow-list data:

```bash
hacl-itdr \
  --events data/windows_security_events.jsonl \
  --events-format windows-security \
  --employees data/employees.csv \
  --config config/detector.toml \
  --allow-list data/tampered_allow_list.txt \
  --baseline data/allow_list_baseline.json \
  --output output/alerts.jsonl \
  --timeline-output output/investigation-timeline.jsonl \
  --report-output output/investigation-report.md
```

| Output | Description |
|---|---|
| `alerts.jsonl` | Detection results and associated evidence. |
| `investigation-timeline.jsonl` | Chronological security events. |
| `investigation-report.md` | Findings, affected identities and recommended actions. |

If you want to monitor your own allow list, create a baseline from a reviewed and approved file:

```bash
hacl-itdr-baseline \
  --allow-list data/allow_list.txt \
  --manifest output/approved-baseline.json \
  --asset-id hacl-primary-allow-list
```

Protect the baseline independently and supply its path to `--baseline` when inspecting the observed file. Adjust detection thresholds in [`config/detector.toml`](config/detector.toml) to suit your environment.

For available command-line options:

```bash
hacl-itdr --help
```

## Example

Running the detector against the supplied Windows Security events, employee records and allow-list data generates three alerts: one critical and two high severity.

![Investigation findings](assets/images/investigation-findings.png)

## Testing

If you'd like to verify the detector's behaviour or make changes to the detection logic, install the development dependencies and run the following checks:

```bash
python -m pip install -e ".[dev]"

ruff check src tests
mypy src tests
hacl-itdr-validate-detections --root .
python -m pytest
```

The test suite covers detection logic, event parsing, integrity monitoring and investigation reporting.

All 98 tests passed, with 92.79% combined statement and branch coverage.

![Test results](assets/images/test-results.png)

These checks also run automatically on Python 3.12 and 3.13 through [GitHub Actions](https://github.com/theluckydraco-stack/hacl-itdr-detector/actions/workflows/ci.yml).

## Limitations

- Password-spray detection groups activity by source IP and may miss distributed attacks or attempts outside the configured time window.
- Authentication events must be supplied in a supported JSONL format; native EVTX parsing and live event collection are not supported.
- Allow-list integrity monitoring relies on an independently protected baseline.
- Integrity alerts use the inspection time, which may prevent correlation with historical authentication events.
- Alerts indicate activity requiring investigation, not confirmed compromise.
- Sigma and KQL validation checks repository field definitions and required tokens; it does not execute the rules in a live SIEM.

See the [architecture](docs/architecture.md) and [threat model](docs/threat-model.md) for implementation details and trust assumptions.

## Roadmap

- Additional identity threat detections.
- Context-aware investigation and response recommendations.
- Historical evidence replay.
- Validation of Sigma and KQL rules in live SIEM environments.

If you have ideas for improving detection coverage or extending the investigation capabilities, I'd be interested to hear them.

## Contributing

Ideas, detection rules and improvements are welcome. See the [contribution guidelines](CONTRIBUTING.md) to get involved.

Distributed under the [MIT licence](LICENSE).
