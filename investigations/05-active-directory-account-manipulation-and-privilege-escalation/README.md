# Investigation 05 — Active Directory Account Manipulation and Privilege Escalation (Simulated Attack)

## Executive Summary

An account manipulation attack was simulated within an isolated Active Directory lab on December 5, 2026. The objective was to investigate a domain security group membership change, determine its effect on resource access, and verify remediation.

Windows Security Events 4728, 5140 and 4729 were correlated with Windows access token information to establish the change in authorization and subsequent removal of access.

**Final disposition:** Closed — Authorized Attack Simulation. Resource-specific privilege escalation demonstrated and remediated.

## 1. Lab Environment and Authorization Baseline

The investigation was conducted within the `soclab.test` domain using DC01 (Windows Server 2022, `172.16.121.10`), a Windows 11 domain member and Wazuh on Ubuntu Server.

The `Finance-Privileged-Access` global security group was configured to provide read access to the `Finance-Restricted` network share containing fictional financial information.

Security Group Management success auditing was enabled on DC01. Success and failure auditing were enabled for User Account Management, File Share and Detailed File Share.

An initial attempt to access the restricted share as `SOCLAB\finance01` was denied before group membership was assigned.

![Initial restricted share access denied](evidence/04-baseline-access-denied.webp)

Supporting evidence: [Account management policy](evidence/01-account-management-audit.webp), [user account auditing](evidence/02-user-account-audit-enabled.webp), [file share auditing](evidence/03-file-share-auditing.webp).

## 2. Investigate Domain Group Membership Modification

Finance Test User (`finance01`) was added to `Finance-Privileged-Access` using the domain Administrator account to simulate an unauthorized permission change.

Wazuh recorded Security Event ID **4728** (record 12100) on DC01. The subject account was `SOCLAB\Administrator`, with logon ID `0x442A5`. The member SID ended in `-1105` and the target group SID ended in `-1109`.

![Wazuh Event 4728 — global security group membership addition](evidence/08-wazuh-4728-group-addition.webp)

Supporting evidence: [Active Directory group membership after addition](evidence/07-group-member-added.webp).

## 3. Authorization and Resource Access

The `whoami` and `whoami /groups` commands confirmed that the Windows 11 session belonged to `SOCLAB\finance01` and that `Finance-Privileged-Access` was enabled in the user's access token. The group SID matched the target SID in Event 4728.

![Finance user identity and updated access token](evidence/09-access-token-with-finance-group.webp)

Wazuh recorded Security Event ID **5140** (record 12209), identifying network share access by `finance01` from `172.16.121.131`. The subject SID matched the member SID in Event 4728, and access mask `0x1` indicated ReadData or ListDirectory access.

![Wazuh Event 5140 — restricted share access](evidence/12-wazuh-5140-share-access.webp)

The restricted directory was successfully accessed and the contents of `Financial-Report.txt.txt` were displayed. Event 5140 establishes share-level access, while the opened report demonstrates file-read access during the simulation.

![Fictional restricted financial report displayed](evidence/11-financial-report-open.webp)

Supporting evidence: [Restricted directory access](evidence/10-restricted-directory-access.webp).

The matching SIDs correlate the domain group modification, the updated user access token and subsequent access to the restricted resource.

## 4. Remediation and Verification

Finance Test User was removed from `Finance-Privileged-Access`. Wazuh recorded Security Event ID **4729** (record 12525). The member SID, group SID and administrative logon ID matched those in Event 4728, associating the addition and removal with the same recorded administrative session on DC01.

![Wazuh Event 4729 — global security group membership removal](evidence/14-wazuh-4729-group-removal.webp)

A subsequent attempt to access the restricted share as `finance01` was denied.

![Restricted share access denied after removal](evidence/16-post-removal-access-denied.webp)

Following a new Windows logon, `whoami /groups` confirmed that the security group was no longer present in the user's access token.

![Refreshed access token without finance group](evidence/17-refreshed-access-token.webp)

Supporting evidence: [Empty group membership](evidence/13-group-membership-removed.webp).

## 5. Wazuh Detection and Event Correlation

The DC01 Security event record IDs establish the sequence of group membership addition (4728 / 12100), network share access (5140 / 12209) and group membership removal (4729 / 12525).

Events 4728 and 4729 were used to investigate the membership changes. The following Wazuh Threat Hunting query was used to review network share activity:

```text
agent.name:"DC01" AND (data.win.system.eventID:"5140" OR data.win.system.eventID:"5145")
```

The query returned 11 alerts over 24 hours under rule 67017, level 3 — A network share was accessed. The native Security log contained 48 matching events within its one-hour filter. Both searches included activity beyond the finance account and restricted share. The selected native 5145 event recorded an audit success.

Supporting evidence: [Native Security log](evidence/05-event-viewer-share-auditing.webp), [Wazuh alert summary](evidence/06-wazuh-share-alerts.webp).

Wazuh recorded the individual membership and resource access events. Correlating sensitive group membership changes with subsequent resource access by the same SID would provide additional detection coverage. A custom correlation rule was not implemented in this investigation.

## 6. MITRE ATT&CK Mapping and Security Impact

The simulated account manipulation is consistent with [T1098.007 — Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/), associated with Privilege Escalation and Persistence.

The group modification provided a previously unauthorized domain identity with read access to restricted financial information. In a production environment, this could violate least privilege and compromise the confidentiality of business data.

The escalation was limited to resource-specific permissions. Domain administrator escalation, sustained persistence, file modification and data exfiltration were not demonstrated. The events alone do not establish malicious intent or compromise of the Administrator account.

## Analyst Assessment

The activity was intentionally generated as an authorized simulated attack. Correlation of the account and group SIDs across Active Directory, Windows access tokens and Wazuh telemetry established the effect of the membership change. Removal of the group membership, renewed access denial and verification of the refreshed access token established remediation within the scope of the exercise.

In a production environment, the membership modification would require verification against approved administrative changes, investigation of the responsible logon session and assessment of other affected resources.

**Disposition:** Closed — Authorized Attack Simulation.

## Evidence and References

The [evidence directory](evidence/) contains all 17 original screenshots.

- [Microsoft — Security group management auditing](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
- [Microsoft — Event 5140](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5140)
- [Microsoft — Event 5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
- [MITRE ATT&CK — T1098.007](https://attack.mitre.org/techniques/T1098/007/)
