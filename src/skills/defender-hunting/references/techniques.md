# Hunting techniques

Each query is a starting shape: run it, rank by prevalence (rarest first), then drill into the rows
behind the values that stand out.

## First seen against a baseline

Processes on a device that never ran there in the previous 29 days. Read the rows with few
`Devices` first. Noise: software updates (the same `FolderPath` shows up on many devices at once).

```kql
let baseline = DeviceProcessEvents
    | where Timestamp between (ago(30d) .. ago(1d))
    | distinct DeviceId, FileName, FolderPath;
DeviceProcessEvents
| where Timestamp > ago(1d)
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, ProcessCommandLine, InitiatingProcessFileName
| join kind=leftanti baseline on DeviceId, FileName, FolderPath
| summarize Devices = dcount(DeviceId), First = min(Timestamp), Example = take_any(ProcessCommandLine) by FileName, FolderPath, InitiatingProcessFileName
| order by Devices asc
```

## Beaconing

A public destination reached in at least 20 of the last 24 hours by few devices. Noise: updaters,
telemetry, EDR and backup agents. Confirm a candidate with `defender_ti` `host_reputation_get`.

```kql
DeviceNetworkEvents
| where Timestamp > ago(1d) and ActionType == "ConnectionSuccess" and RemoteIPType == "Public"
| summarize Connections = count(), ActiveHours = dcount(bin(Timestamp, 1h)), Devices = dcount(DeviceId), Example = take_any(DeviceName) by RemoteIP, RemoteUrl, InitiatingProcessFileName
| where ActiveHours >= 20 and Devices <= 3
| order by Devices asc, ActiveHours desc
```

## Process ancestry

Script hosts and shells stacked by grandparent, parent and child. Rare chains come first: an Office
application or a browser starting a script host or a shell deserves a look.

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe")
| summarize Count = count(), Devices = dcount(DeviceId), Example = take_any(ProcessCommandLine) by GrandParent = InitiatingProcessParentFileName, Parent = InitiatingProcessFileName, FileName
| order by Devices asc, Count asc
```

## Lateral movement

One source logging on to many devices, and shells started by remote-execution parents (WMI, WinRM,
services and PsExec). Noise: admin jump hosts, vulnerability scanners, deployment tools.

```kql
DeviceLogonEvents
| where Timestamp > ago(7d) and ActionType == "LogonSuccess" and LogonType in ("Network", "RemoteInteractive")
| where isnotempty(RemoteIP) and RemoteIPType != "Loopback"
| summarize Targets = dcount(DeviceId), TargetNames = make_set(DeviceName, 20), First = min(Timestamp), Last = max(Timestamp) by AccountDomain, AccountName, RemoteIP, LogonType
| where Targets >= 5
| order by Targets desc
```

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("wmiprvse.exe", "wsmprovhost.exe", "services.exe")
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "mshta.exe")
| summarize Count = count(), Devices = dcount(DeviceId), Example = take_any(ProcessCommandLine) by InitiatingProcessFileName, FileName, AccountName
| order by Devices asc, Count asc
```

## Credential access

Handles opened on LSASS by unusual processes, and known dump command lines. Noise: AV, EDR and
backup agents; check the signer with `defender_machines` `file_get`.

```kql
DeviceEvents
| where Timestamp > ago(7d) and ActionType == "OpenProcessApiCall" and FileName =~ "lsass.exe"
| summarize Count = count(), Devices = dcount(DeviceId), Example = take_any(InitiatingProcessCommandLine) by InitiatingProcessFileName, InitiatingProcessFolderPath
| order by Devices asc
```

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "rundll32.exe" and ProcessCommandLine has "comsvcs" and ProcessCommandLine has "minidump")
    or (FileName =~ "procdump.exe" and ProcessCommandLine has "lsass")
    or (FileName =~ "reg.exe" and ProcessCommandLine has "save" and ProcessCommandLine has_any ("sam", "security", "system"))
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName, ReportId
```

## Mail to endpoint

Email attachments that later ran as a process. Needs the Defender for Office 365 tables; a missing
`EmailAttachmentInfo` proves nothing.

```kql
EmailAttachmentInfo
| where Timestamp > ago(7d) and isnotempty(SHA256)
| summarize by SHA256, AttachmentName = FileName, RecipientEmailAddress, NetworkMessageId
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp > ago(7d) and isnotempty(SHA256)
    | project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, SHA256, ReportId
  ) on SHA256
| project Timestamp, DeviceName, AccountName, RecipientEmailAddress, AttachmentName, FileName, FolderPath, ProcessCommandLine, NetworkMessageId, ReportId
```

## Alert roll-up

Devices and accounts with the most distinct medium and high alerts. Start here when the question is
"what is on fire".

```kql
AlertInfo
| where Timestamp > ago(7d) and Severity in ("High", "Medium")
| project AlertId, Title, Severity
| join kind=inner (
    AlertEvidence
    | where Timestamp > ago(7d) and EntityType in ("Machine", "User")
    | project AlertId, EntityType, DeviceName, AccountUpn
  ) on AlertId
| summarize Alerts = dcount(AlertId), Titles = make_set(Title, 10) by DeviceName, AccountUpn
| order by Alerts desc
```
