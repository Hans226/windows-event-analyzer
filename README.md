# windows-event-analyzer

Python tool that analyzes exported Windows Security events and rebuilds a short incident timeline: brute force, successful logon after failures, new accounts, privilege escalation and log clearing.

## Detections
| Event ID | Meaning | What the tool does |
|---|---|---|
| 4625 | Failed logon | Counts failures per source IP, flags IPs above a threshold |
| 4624 | Successful logon | Flags logons from a brute-forcing IP that happened *after* its first failure |
| 4720 | User account created | Reports who created which account |
| 4728 / 4732 / 4756 | Member added to a group | Flags additions to privileged groups (Administrators, Domain Admins, ...) |
| 1102 | Audit log cleared | Reports who cleared the Security log |

## Usage
```powershell
python analyzer.py sample_events.xml
python analyzer.py my_events.xml --threshold 10
```

### Exporting your own events (run PowerShell as administrator)
```powershell
wevtutil qe Security /q:"*[System[(EventID=4624 or EventID=4625 or EventID=4720 or EventID=4732)]]" /c:1000 /rd:true /f:xml | Out-File -Encoding utf8 my_events.xml
```

## Example output
=== Windows Security log analysis ===
Events parsed: 12 (4625: 7, 4624: 2, 4720: 1, 4732: 1, 1102: 1)

Findings (5):
  09:15:01  MEDIUM Brute force: 6 failed logons from 203.0.113.45 (users tried: admin, administrator, backup, svc_sql)
  09:15:20  HIGH   Successful logon (type 3) for 'administrator' from 203.0.113.45 after failed attempts - possible compromise
  09:17:42  MEDIUM User account created: helpdesk2 by administrator
  09:18:05  HIGH   Member S-1-5-21-1111111111-2222222222-3333333333-1105 added to Administrators by administrator
  09:21:30  HIGH   Security audit log cleared by administrator

## MITRE ATT&CK
- [T1110 - Brute Force](https://attack.mitre.org/techniques/T1110/)
- [T1136.001 - Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)
- [T1098 - Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- [T1070.001 - Indicator Removal: Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)

## Limitations
- Works on exported XML, not directly on .evtx files
- Event time is read with one-second precision
- Fixed thresholds, no time-window detection yet

## Ideas for improvement
- Time-window detection (e.g. 5 failures within 60 seconds)
- Direct .evtx reading
- Detect logon types typical for lateral movement (type 3 / 10 from internal hosts)
- Export report to JSON, Sigma rule equivalents for each detection