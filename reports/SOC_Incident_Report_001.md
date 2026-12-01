# SOC Incident Report 001 — Suspected Account Compromise and Potential Data Exfiltration

**Lab:** Splunk Cloud SOC Home Lab  
**Incident date:** November 30, 2026 (UTC)  
**Report prepared:** December 1, 2026  
**Status:** Investigation completed to the extent supported by the supplied dataset; follow-up required in a real environment  
**Priority:** High for triage in this *simulated* exercise (not an organizational severity determination)  
**Evidence:** 19 synthetic Windows Security, Sysmon-style, and network-flow records indexed into Splunk Cloud; eight original screenshots included in the appendix

> **Training disclosure:** This is a fictional incident using synthetic security events. The work demonstrates real Splunk log ingestion, SPL querying, correlation, visualization, and investigative reporting. No real organization was compromised and no real user information was transferred. The IP addresses `203.0.113.45` and `198.51.100.77` are reserved documentation addresses, not attributable attacker infrastructure.

## Executive Summary

An SPL detection identified four failed network logons to `finance.lee` from `203.0.113.45`, followed by a successful logon at 08:52:16 UTC. The account then generated a successful audited request to read `2026_Payroll_Records.xlsx` from `FILE-SRV-01`. Subsequent synthetic endpoint records describe the creation of `payroll_backup.7z` from the spreadsheet and a PowerShell upload command referencing that archive. Network-flow telemetry associates a 48.6 MB outbound HTTPS transfer from `FIN-WKS-07` with `powershell.exe`.

A second endpoint, `HR-WKS-03`, contacted the same external destination, then originated failed and successful authentication to `FILE-SRV-01` using the `svc_backup` account. A special-privileges event was logged for that session.

**Assessment:** The sequence is **highly suspicious and consistent with possible credential compromise and unauthorized data exfiltration**. The available records do not independently verify the content delivered to the external endpoint, the legitimacy of the actions, a connection between the two endpoints beyond shared destination, or actual file access by `svc_backup`. A real SOC should escalate and investigate without calling this a confirmed breach solely on this evidence.

## Scope and Data Sources

- Splunk Cloud, dataset `synthetic_security_events.csv` (19 records), uploaded with `sourcetype=csv`, `host=soc-lab-sim`, `index=main`.
- Seven Windows Event ID 4624 records, six Event ID 4625 records, one Event ID 4672 record, and one Event ID 5145 record; two illustrative Sysmon-style process records (`event_id=1`) and two illustrative network-flow records (`event_id=NETFLOW`).
- This small, preconstructed dataset is **not comprehensive endpoint telemetry or forensic evidence**; absence of an event is not proof that activity did not happen.
- Note that real Windows Event 5145 records an audited detailed network share access check; it is not by itself definitive proof that a whole file was read or copied. Real Sysmon Event ID 1 denotes process creation; the `Action=` values in the synthetic rows are scenario annotations, not a full native Sysmon event schema.

## Key Event Timeline (UTC)

| Time | System | Evidence | Interpretation |
|---|---|---|---|
| 08:46:07 | `DC-01` | Successful 4624 for `finance.lee` from `10.20.10.17` | Earlier internal-source login; authorization not independently validated |
| 08:51:25–08:52:02 | `DC-01` | Four 4625 failures for `finance.lee` from `203.0.113.45` | Repeated failed authentication attempts |
| 08:52:16 | `DC-01` | 4624 success for `finance.lee` from same IP | Suspicious failure-to-success pattern; not by itself proof of takeover |
| 08:53:41 | `FILE-SRV-01` | 5145, `finance.lee`, `Share=Finance;File=2026_Payroll_Records.xlsx;Requested=ReadData;AuditResult=Success` | Successful audited access check for sensitive payroll file |
| 08:53:55 | `FIN-WKS-07` | Synthetic process event: `7z.exe`, archive input payroll spreadsheet, output `payroll_backup.7z` | Archive creation indicated by scenario telemetry |
| 08:54:02 | `FIN-WKS-07` | Synthetic process event: `powershell.exe`, upload referencing `payroll_backup.7z` | Possible upload attempt involving archive |
| 08:54:19 | `FIN-WKS-07` | Outbound HTTPS, 48.6 MB to `198.51.100.77`, process `powershell.exe` | Transfer correlates with PowerShell process; delivered contents unverified |
| 08:57:14 | `HR-WKS-03` | Outbound HTTPS, 1.2 MB to same destination | Additional activity warranting separate endpoint investigation |
| 09:01:12 | `FILE-SRV-01` | 4625 failed login for `svc_backup` from `10.20.30.23` | Backup-account authentication attempt from HR endpoint |
| 09:01:24 | `FILE-SRV-01` | 4624 successful login and 4672 special privileges for `svc_backup` | Privileged logon; 4672 does not prove privilege escalation |

## Findings and Confidence

1. **Observed — suspicious authentication:** Four failed attempts followed by one success for the same account and source IP within 51 seconds. The detection used a five-minute sliding window and matched one event in this dataset.
2. **Observed — sensitive file access check:** The sole Event 5145 record is attributed to `finance.lee` for the payroll spreadsheet. This event should not be exaggerated into confirmed complete file retrieval.
3. **Observed — archive and upload sequence:** Synthetic process logs name the payroll file, archive and PowerShell upload; the network record logs 48.6 MB sent by the PowerShell process. **Inference:** probable unauthorized exfiltration if the activity is not part of an approved workflow; the precise contents received remain unverified.
4. **Observed — second endpoint and privileged authentication:** `HR-WKS-03` contacted the same destination; `svc_backup` then authenticated to the file server with a privileged logon. **Inference:** possible compromised credentials or attempted internal movement, not confirmed lateral movement.
5. **Not established:** No Event 5145 in the supplied dataset is attributed to `svc_backup`. This does **not** prove that the account accessed no files or could not access them.

## Recommended Response (for a Real Environment)

**Immediate:** Escalate to incident response; assess business impact; contain suspected endpoints and affected identities under approved playbooks; revoke active sessions/tokens and reset credentials as appropriate. Preserve volatile evidence when feasible under established procedures; avoid indiscriminate wiping or destroying evidence.

**Investigative:** Confirm employee and change-management authorization; review identity-provider/MFA records, device association, and session history; collect endpoint process trees and command lines, PowerShell script-block logs if available, archive metadata/hashes, file audit records, proxy/firewall logs, TLS inspection or cloud service logs where lawful and available. Investigate whether the external destination received the archive and whether the two endpoints were connected by common credentials, malware, or administrative activity. Review `svc_backup` permissions, normal usage locations, and server access auditing.

**Recovery:** Remove any confirmed persistence, rotate exposed secrets, restore or rebuild affected systems as authorized, validate secure configuration and monitoring, and monitor for recurrence. Legal/privacy stakeholders—not the Tier 1 analyst alone—determine notification obligations based on verified exposure and applicable policy/law.

## Detection Engineering: SPL

The following query produced one matching event against the 19-row synthetic dataset:

```spl
index=main host="soc-lab-sim" sourcetype=csv (event_id=4624 OR event_id=4625)
| eval is_failure=if(tostring(event_id)="4625",1,0)
| sort 0 _time
| streamstats time_window=5m sum(is_failure) as failures_last_5m by account source_ip
| where tostring(event_id)="4624" AND failures_last_5m>=3
| table _time hostname account source_ip failures_last_5m details
```

**Detection limitations:** Credential-guessing patterns can result from ordinary mistakes; an attacker may use one attempt, many source IPs, or previously stolen credentials and evade this specific rule. Consider baselining, source/device reputation, user context, MFA signals, thresholds, and suppression before production use. This is a historical lab search, **not** a scheduled alert or proven production-quality detection.

## Portfolio Evidence — Screenshots and Interpretation

The following screenshots are original captures from the student's Splunk Cloud session using **synthetic event data**. The captions distinguish directly observed output from security interpretations. All eight images are included in the repository and as full-page exhibits in the PDF report.

### Exhibit 01. Detection result

One SPL detection match identifies finance.lee with four prior failures from 203.0.113.45 within a five-minute window.

![Exhibit 01: Detection result](../screenshots/02-Suspicious-Login-Detection.png)

### Exhibit 02. Authentication overview

Dashboard chart summarizes seven successful and six failed Windows authentication events across the synthetic dataset.

![Exhibit 02: Authentication overview](../screenshots/03-Authentication-Overview.png)

### Exhibit 03. Account activity comparison

The grouped bar chart identifies finance.lee as the account with the highest failed-logon count.

![Exhibit 03: Account activity comparison](../screenshots/04-Account-Activity.png)

### Exhibit 04. Complete monitoring dashboard

The fourth panel compares authentication outcomes by source IP; the screenshot also documents all four working dashboard panels.

![Exhibit 04: Complete monitoring dashboard](../screenshots/05-Source-IP-Analysis.png)

### Exhibit 05. Finance incident timeline

Eleven correlated entries connect login attempts, a file-access check, archive creation, a PowerShell upload action, and two network transfers.

![Exhibit 05: Finance incident timeline](../screenshots/07-Finance-Incident-Timeline.png)

### Exhibit 06. Cross-endpoint investigation

Seven events show the second endpoint contacting the same destination and subsequent service-account authentication to the file server.

![Exhibit 06: Cross-endpoint investigation](../screenshots/08-Privileged-Account-Investigation.png)

### Exhibit 07. Service account review

Three events for svc_backup show a failure, a success, and an event 4672 privileged logon; no file-access event is present in this subset.

![Exhibit 07: Service account review](../screenshots/09-Service-Account-Authentication-Analysis.png)

### Exhibit 08. Sensitive file-access review

The sole event 5145 in the dataset refers to finance.lee and a successful audited read-access check on the payroll spreadsheet.

![Exhibit 08: Sensitive file-access review](../screenshots/10-Sensitive-File-Access-Review.png)

**Evidence limitations:** These screenshots document queries and results against a deliberately small simulated dataset; they do not constitute independent forensic acquisition, chain-of-custody records, proof of received upload contents, or proof of malicious attribution. Browser interface warnings do not affect the evidentiary interpretation of the visible search results.

## Skills Demonstrated

Splunk Cloud data ingestion; CSV parsing and timestamp review; SPL (`stats`, `eval`, `streamstats`, `table`, `sort`); Windows authentication event interpretation; event correlation; identity and privileged account assessment; SOC triage; evidence-based written reporting; identifying investigative limitations.

## Lessons Learned

An alert is not proof of a breach. Strong investigations connect evidence across identity, endpoint, file access, and network data, explicitly distinguish observed facts from inferences, and identify what additional evidence is required before making claims about data loss or attacker movement.
