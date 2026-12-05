# SOC Analyst Investigation Lab

## Overview

This hands-on SOC lab uses Wazuh to monitor a Windows 11 endpoint and Windows Server domain controller, investigate security alerts, and correlate evidence from Windows event logs, Sysmon and Active Directory Kerberos telemetry. Each investigation documents the activity, supporting evidence, findings, and final analyst assessment.

## Completed Investigations

| Investigation | Focus | Key Evidence |
|---|---|---|
| [01 — Windows Authentication Failure](investigations/01-windows-authentication-failure/README.md) | Failed local authentication and alert analysis | Windows Event ID 4625, Wazuh Rule 60122 |
| [02 — Remote SSH Authentication and Privilege Change](investigations/02-remote-ssh-authentication-privilege-change/README.md) | Remote authentication, administrator group membership, and account modification | OpenSSH logs, Windows Event IDs 4624, 4732, 4672, 4738 |
| [03 — Sysmon Process Execution and Discovery](investigations/03-sysmon-process-execution-and-discovery/README.md) | Process creation, parent-child correlation, and account discovery | Sysmon Event ID 1, process GUIDs, Wazuh Rule 92031, MITRE ATT&CK T1087 |
| [04 — Active Directory Password Spraying (Simulated Attack)](investigations/04-active-directory-password-spraying/README.md) | Multi-account Kerberos authentication failure correlation and detection coverage | Windows Event ID 4771, failure code 0x18, Wazuh Rule 60104, MITRE ATT&CK T1110.003 |
| [05 — Active Directory Account Manipulation and Privilege Escalation (Simulated Attack)](investigations/05-active-directory-account-manipulation-and-privilege-escalation/README.md) | Domain group membership, resource authorization, impact assessment and remediation validation | Windows Events 4728, 5140, 4729; SID and access-token correlation; MITRE ATT&CK T1098.007 |

Investigations 01–03 were authorized benign tests. Investigations 04–05 were authorized simulated attacks using genuine lab-generated telemetry. Investigation 04 identified password-spraying behavior; Investigation 05 demonstrated resource-specific authorization expansion and remediation. Neither report establishes compromise of a real production account.

## Lab Environment

| Component | Technology |
|---|---|
| Monitored endpoint | Windows 11 Pro |
| Endpoint telemetry | Windows Event Logs, Microsoft Sysmon, OpenSSH |
| SIEM server | Ubuntu Server |
| SIEM platform | Wazuh Manager, Indexer, and Dashboard |
| Domain controller | Windows Server 2022 (DC01), Active Directory Domain Services, DNS, Kerberos |
| Virtualization | VMware Fusion and UTM |
| Administration | PowerShell, Command Prompt, Linux terminal |

### Architecture

```text
Windows 11 Pro                         DC01 (Windows Server)
  Windows Event Logs                     AD DS / Security logs
  Sysmon / OpenSSH logs                  SMB share audit logs
          ↓                                      ↓
     Wazuh Agent                            Wazuh Agent
          └───────────────┬──────────────────────┘
                          ↓
                     Wazuh Manager
                          ↓
                     Wazuh Indexer
                          ↓
                     Wazuh Dashboard
```

## Skills Demonstrated

- SIEM deployment, endpoint monitoring, and alert triage
- Windows authentication and privilege-change analysis
- Remote SSH authentication and source-address correlation
- Sysmon process creation and parent-child process analysis
- Event ID, process ID, and process GUID correlation
- MITRE ATT&CK classification and detection rule interpretation
- Windows, Linux, and network troubleshooting
- Active Directory and Kerberos authentication monitoring
- Multi-account password-spraying pattern analysis and detection coverage assessment
- Domain group membership and SID-based authorization correlation
- SMB resource access analysis, confidentiality impact assessment and remediation verification
- Evidence-based investigation and technical documentation

## Investigation Workflow

```text
Generate controlled activity
          ↓
Review endpoint telemetry and SIEM alerts
          ↓
Correlate evidence and assess activity
          ↓
Classify and document findings
```

## Planned Expansion

- Domain account lockout investigations
- Independent multi-stage simulated incident investigation
- Sysmon network connection telemetry
- Multi-system security event correlation

## Disclaimer

All activity is conducted within an isolated, personally owned virtual lab for educational and defensive cybersecurity purposes. No testing is performed against systems without authorization.
