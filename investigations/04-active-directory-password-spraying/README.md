# Investigation 04 — Active Directory Password Spraying (Simulated Attack)

## Executive Summary

A controlled password-spraying attack was simulated against four standard Active Directory test accounts in an isolated SOC lab. Windows Security Event ID 4771 and Wazuh alerts were correlated to identify a multi-account authentication failure pattern and evaluate the existing detection coverage.

Four distinct domain identities experienced Kerberos pre-authentication failures from the same client IP address within 29 seconds. The observed pattern was consistent with password spraying (MITRE ATT&CK T1110.003).

**Final disposition:** Closed — Authorized Attack Simulation. No successful account compromise demonstrated by the reviewed evidence.

## 1. Lab Environment

| Component | Configuration |
|---|---|
| Active Directory domain | soclab.test |
| Domain controller | DC01 — Windows Server 2022, UTM |
| Domain controller IP | 172.16.121.10 |
| Domain member | Windows 11 Pro, VMware Fusion |
| Domain member Wazuh agent | Windows11EndpointVM (ID 001), 172.16.121.131 |
| SIEM | Wazuh on Ubuntu Server |
| Organizational unit | SOC-Test-Users |
| Authentication protocol | Kerberos |

Four nonprivileged test identities were created within the dedicated organizational unit. Kerberos success and failure auditing was enabled on DC01 before the exercise, and the domain controller was enrolled as a Wazuh agent.

![Active Directory test users](evidence/01-active-directory-test-users.webp)

![Kerberos audit policy configuration](evidence/02-kerberos-audit-policy.webp)

## 2. Initial Alert and Evidence Collection

The attack simulation generated failed domain authentication attempts involving finance01, hr01, engineering01 and support01. The activity was authorized and restricted to dedicated lab accounts.

On DC01, Windows Event Viewer was filtered for Security Event ID 4771. The Wazuh Threat Hunting query below returned four corresponding alerts:

```text
agent.name:"DC01" AND data.win.system.eventID:"4771"
```

![Wazuh authentication failure alerts](evidence/03-wazuh-alert-summary.webp)

## 3. Event Timeline

December 5, 2026 — DC01 local time.

| Time | Target account | Event record ID | Event ID | Failure code |
|---|---|---:|---:|---|
| 13:07:04 | finance01 | 10923 | 4771 | 0x18 |
| 13:07:14 | hr01 | 10933 | 4771 | 0x18 |
| 13:07:26 | engineering01 | 10946 | 4771 | 0x18 |
| 13:07:33 | support01 | 10947 | 4771 | 0x18 |

**Total:** Four distinct accounts, one common client IP address, 29 seconds.

### Native Windows Security log evidence

![Finance account authentication failure](evidence/04-event-viewer-finance01.webp)

![HR account authentication failure](evidence/05-event-viewer-hr01.webp)

![Engineering account authentication failure](evidence/06-event-viewer-engineering01.webp)

![Support account authentication failure](evidence/07-event-viewer-support01.webp)

## 4. Technical Analysis

Four distinct Active Directory users within the SOC-Test-Users organizational unit were targeted for authentication in quick succession. All requests originated from the same client IP address (172.16.121.131), returned the same Kerberos failure code (0x18), and occurred within a 29-second interval.

This pattern is consistent with password spraying, in which an attacker tests a common password or a small set of passwords across multiple accounts rather than attempting many passwords against a single account.

| Field | Observed value |
|---|---|
| Event ID | 4771 — Kerberos pre-authentication failed |
| Failure code | 0x18 — invalid pre-authentication information, commonly associated with an incorrect password |
| Client address | ::ffff:172.16.121.131 |
| Service name | krbtgt/SOCLAB |
| Pre-authentication type | 2 — encrypted timestamp |
| Reporting computer | DC01.soclab.test |

The client address is an IPv4-mapped IPv6 representation of 172.16.121.131. The Wazuh agent address identifies the reporting domain controller, not the authentication source. The service name identifies the Kerberos ticket-granting service. These failures occurred at pre-authentication and do not demonstrate successful TGT issuance.

### Source host identification

The Wazuh agent inventory lists Windows11EndpointVM (agent ID 001) as active at 172.16.121.131, matching the client address in all four Kerberos failures. This supports attribution of the simulated activity to the Windows 11 endpoint. The inventory snapshot provides contextual asset identification, but does not independently establish historical IP assignment at the exact event times or identify the originating process.

### Wazuh event details

![Finance Kerberos failure details](evidence/08-wazuh-finance01.webp)

![HR Kerberos failure details](evidence/09-wazuh-hr01.webp)

![Engineering Kerberos failure details](evidence/10-wazuh-engineering01.webp)

![Support Kerberos failure details](evidence/11-wazuh-support01.webp)

## 5. Wazuh Detection and Coverage

| Field | Observed value |
|---|---|
| Wazuh Rule ID | 60104 |
| Rule description | Windows audit failure event |
| Rule level | 5 |
| Individual alerts | 4 |
| Dedicated password-spraying correlation alert | Not demonstrated |

The native Security log and Wazuh alert records corroborate the four authentication failures. The displayed rule detects individual audit failures; the reviewed evidence does not demonstrate a dedicated correlation alert for the multi-account pattern.

A proposed detection improvement is to correlate Event ID 4771 failures with code 0x18 by common source address and distinct target usernames within an observation window. A custom rule was not implemented or validated in this investigation.

## 6. MITRE ATT&CK Mapping

| Tactic | Technique |
|---|---|
| Credential Access (TA0006) | [T1110.003 — Password Spraying](https://attack.mitre.org/techniques/T1110/003/) |

The mapping describes the authorized simulation and the observed authentication pattern. The event logs alone do not reveal which passwords were attempted or establish malicious intent.

## 7. Scope and Impact Assessment

The reviewed telemetry establishes four failed Kerberos pre-authentication attempts involving distinct domain identities and a common source address. It does not independently establish whether the same password was attempted against every account, the originating process, the identity of an attacker, or whether any subsequent authentication succeeded.

In a production environment, similar activity could also originate from authorized security testing or an application using outdated credentials. The Wazuh inventory corroborates the source-host association in this lab; historical address assignment and source-host ownership would still require verification in a production investigation. Successful authentication and post-authentication activity were not reviewed, so absence of compromise cannot be conclusively established.

## 8. Recommended Response

For a comparable production alert:

- Verify source-host ownership and whether the activity was authorized.
- Review subsequent Events 4768, 4769, 4624 and 4625 for the targeted accounts.
- Correlate endpoint process telemetry, account lockouts and resource access records.
- Escalate unexplained activity according to incident response procedures and consider containment based on verified impact.
- Develop and validate a multi-account authentication correlation rule against benign and simulated activity.

These are recommendations, not actions performed during the exercise.

## Analyst Assessment

The activity was generated as an authorized simulated attack within an isolated personal lab. Cross-account, source-address and temporal correlation identified a pattern consistent with password spraying. Wazuh successfully recorded the underlying security failures.

**Disposition:** Closed — Authorized Attack Simulation. No successful account compromise demonstrated by the reviewed evidence.

## Evidence and References

The screenshot references above correspond to the evidence folder for this investigation.

- [Microsoft — Windows Security Event 4771](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4771)
- [MITRE ATT&CK — Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
