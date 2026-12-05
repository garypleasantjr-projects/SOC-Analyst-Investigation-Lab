# Investigation 05 — Active Directory Account Manipulation and Privilege Escalation (Simulated Attack)

## Executive Summary

On December 5, 2026, an authorized account manipulation attack was simulated within an isolated Active Directory environment. The investigation correlated a domain security group modification with subsequent access to restricted financial information and verified the effectiveness of remediation.

Windows Security Events 4728, 5140 and 4729, together with Windows access token analysis, demonstrated resource-specific privilege escalation and subsequent revocation of access.

**Disposition:** Closed — Authorized Attack Simulation. Resource-specific access expansion demonstrated and remediated.

## 1. Environment and Authorization Baseline

The investigation was conducted within the `soclab.test` domain using DC01 (Windows Server 2022, 172.16.121.10), a Windows 11 domain member and Wazuh on Ubuntu Server. A dedicated global security group, `Finance-Privileged-Access`, controlled read access to the `Finance-Restricted` SMB share containing fictional financial information. The test account, `SOCLAB\finance01`, initially lacked membership in that group.

Security Group Management success auditing was enabled. User Account Management, File Share and Detailed File Share auditing were configured to record success and failure. The initial access attempt was denied, establishing the authorization baseline. The denial dialog does not identify the account; attribution relies on the controlled test context.

![Initial restricted share access denied](evidence/04-baseline-access-denied.webp)

Supporting evidence: [Account management policy](evidence/01-account-management-audit.webp), [updated user auditing](evidence/02-user-account-audit-enabled.webp), [file share auditing](evidence/03-file-share-auditing.webp).

## 2. Account Manipulation

An authorized administrator added Finance Test User (`finance01`) to `Finance-Privileged-Access`, simulating an unauthorized expansion of resource permissions. Wazuh captured Event ID **4728** (record 12100) on DC01, identifying `SOCLAB\Administrator` as the account responsible for the change.

![Wazuh Event 4728 — global security group membership addition](evidence/08-wazuh-4728-group-addition.webp)

The event identified the administrator's logon ID as `0x442A5`, the affected user's SID ending in `-1105`, and the security group's SID ending in `-1109`. These identifiers establish the account performing the modification, the identity receiving additional permissions and the group affected. They do not independently establish malicious intent or the human operator's identity.

Supporting evidence: [Active Directory group membership after addition](evidence/07-group-member-added.webp).

## 3. Authorization and Security Impact

The `whoami` output confirmed the Windows session belonged to `SOCLAB\finance01`. The `whoami /groups` output showed the newly assigned group as enabled in the user's access token. Its full SID matched the group SID recorded in Event 4728.

![Finance user identity and updated access token](evidence/09-access-token-with-finance-group.webp)

Wazuh subsequently recorded Event ID **5140** (record 12209), identifying `finance01` accessing the restricted share from `172.16.121.131`. The subject SID matched the member SID in Event 4728. The access mask was `0x1`, representing ReadData or ListDirectory.

![Wazuh Event 5140 — restricted share access](evidence/12-wazuh-5140-share-access.webp)

The restricted directory became accessible, and the contents of `Financial-Report.txt.txt` were displayed. Event 5140 establishes share-level access; the Notepad screenshot separately demonstrates that the fictional report contents were viewed. A file-specific 5145 or 4663 event was not established for that read.

![Fictional restricted financial report displayed](evidence/11-financial-report-open.webp)

Supporting evidence: [Restricted directory access](evidence/10-restricted-directory-access.webp).

The matching user and group SIDs connect the membership modification, updated authorization state and subsequent resource access. In a production environment, comparable activity could violate least privilege and expose confidential information. The simulation did not demonstrate domain administrator escalation, file modification, data exfiltration or compromise of the Administrator account.

## 4. Remediation and Validation

The Administrator account removed Finance Test User from the finance security group. Wazuh captured Event ID **4729** (record 12525) on DC01. The member SID, group SID, responsible account and administrative logon ID matched Event 4728, associating both changes with the same recorded administrative session.

![Wazuh Event 4729 — global security group membership removal](evidence/14-wazuh-4729-group-removal.webp)

During the initial verification, access to the restricted share was denied again, although the existing user token still contained the removed group. Windows access tokens and network authentication sessions can retain authorization information after directory membership changes; the exact reason for this discrepancy was not independently established.

![Restricted share access denied after removal](evidence/16-post-removal-access-denied.webp)

A later `whoami /groups` check confirmed that the refreshed token no longer contained `Finance-Privileged-Access`.

![Refreshed access token without finance group](evidence/17-refreshed-access-token.webp)

The directory membership removal, corresponding audit event, renewed access denial and refreshed token support successful remediation. The denial screenshot preceded the final token check; a separate share retry from that refreshed session was not captured.

Supporting evidence: [Empty group membership](evidence/13-group-membership-removed.webp), [initial post-removal token](evidence/15-post-removal-stale-token.webp).

## 5. Event Correlation and Detection Coverage

The DC01 Security event records establish the sequence of membership addition (4728 / 12100), restricted share access (5140 / 12209) and membership removal (4729 / 12525). Exact timestamps for these expanded records were not visible in the screenshots.

The Wazuh investigation used Event IDs 4728 and 4729 to identify membership changes and the following query to review share activity:

~~~text
agent.name:"DC01" AND (data.win.system.eventID:"5140" OR data.win.system.eventID:"5145")
~~~

The broad share query returned 11 alerts over 24 hours under Wazuh rule 67017, level 3. The native Security log contained 48 matching events within its one-hour filter. These counts include background activity and are not specific to the affected account or finance share. The selected native 5145 event was an Audit Success, not evidence of the original denial.

Supporting evidence: [Native Security log](evidence/05-event-viewer-share-auditing.webp), [Wazuh alert summary](evidence/06-wazuh-share-alerts.webp).

The simulated behavior maps to [MITRE ATT&CK T1098.007 — Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/) under Privilege Escalation and Persistence. The evidence demonstrates additional resource permissions, not sustained persistence or an actual malicious intrusion.

Wazuh surfaced the underlying events. A dedicated correlation rule was not demonstrated. A recommended improvement is to correlate sensitive group membership additions with subsequent resource access by the same SID, accounting for approved administrative changes.

## Analyst Assessment

The investigation demonstrated the relationship between Active Directory group membership, Windows access tokens and resource authorization. The simulated permission change exposed fictional restricted information, and the subsequent corrective action restored the observed authorization baseline.

In a production investigation, the analyst should verify change approval, investigate the responsible administrative session, review other affected accounts and resources, and escalate unexplained activity. Following authorized remediation, affected sessions should be refreshed or invalidated as appropriate, with effective access verified.

**Final disposition:** Closed — Authorized Attack Simulation. No actual confidential business data or unauthorized third-party systems were involved.

## Evidence and References

All 17 original screenshots are available in the [evidence folder](evidence/).

- [Microsoft — Security group management auditing](https://learn.microsoft.com/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-security-group-management)
- [Microsoft — Event 5140](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5140)
- [Microsoft — Event 5145](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-5145)
- [MITRE ATT&CK — T1098.007](https://attack.mitre.org/techniques/T1098/007/)
