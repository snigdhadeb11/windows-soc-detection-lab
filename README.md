# Windows SOC Detection Lab

[Open the live dashboard](https://snigdhadeb11.github.io/windows-soc-detection-lab/)

A beginner SOC portfolio lab that turns synthetic Windows Security events into dashboard views and triage alerts. The fixture uses normalized fields, with a modeled PowerShell indicator and approval flag. No live systems, SIEM, or external telemetry are required.

## Reproduce the checks

1. Open the live dashboard or open `index.html` in a modern browser.
2. Select **Mixed activity**. Inspect failed logins grouped by source IP, ranked process starts, and the new-account list. Confirm three alerts appear.
3. Select **Benign baseline**. Confirm ordinary activity still appears in the dashboard and that the alert count is zero.
4. Select **Run validation**. Confirm all six checks pass, including the ten-minute boundary, per-source grouping, and the process and account exclusions.

## Detection logic

| Alert | Windows event | Trigger | ATT&CK mapping |
| --- | --- | --- | --- |
| Possible brute force | 4625, failed logon | At least five failed logons from one source IP within a rolling ten-minute window | [T1110](https://attack.mitre.org/techniques/T1110/) |
| PowerShell encoded-command indicator | 4688, process creation | PowerShell or pwsh process with a modeled encoded-command flag | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) |
| Unapproved local account | 4720, user account creation | Local account creation without approval in the fixture | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) |

The process ranking provides workload context. The process alert uses the separate PowerShell indicator. Alerts are triage leads and require supporting evidence before an analyst can confirm an incident. In a real deployment, the encoded-command indicator would require command-line telemetry and an approval signal would come from change-management records.

## Validation expectations

The mixed fixture includes a burst exactly at the ten-minute threshold. The negative cases cover events outside that window, events from different source addresses, routine PowerShell, and non-local account creation. The benign fixture also includes an approved local account.

[Windows audit policy reference](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/advanced-audit-policy-configuration)
