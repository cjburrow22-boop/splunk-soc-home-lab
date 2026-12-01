# Splunk SOC Home Lab 001 — Authentication Detection and Incident Triage

A practical **blue-team portfolio project** built in Splunk Cloud using **19 fictional security events**. I configured event ingestion, built detection logic in SPL, created a four-panel dashboard, investigated suspected unauthorized activity, and documented what the logs supported and what remained unverified.

> **Training disclosure:** This is a simulated incident with synthetic records, not an actual organizational breach. The Splunk queries and dashboard were run by the student in a live Splunk Cloud trial. All public-looking threat IPs in the dataset are reserved documentation addresses.

![Four-panel Splunk SOC dashboard](screenshots/05-Source-IP-Analysis.png)

## Project results

- Indexed **19 synthetic events**: seven successful Windows logons (4624), six failures (4625), one privileged logon (4672), one audited file-access check (5145), two synthetic process events, and two synthetic network flows.
- Wrote SPL to flag **three or more failed logins followed by a success**, from the same user and IP within **five minutes**. The query returned one match: `finance.lee`, four failures then one success.
- Built a four-panel dashboard covering suspicious authentication, successful vs. failed logons, per-account activity, and source-IP activity.
- Correlated a payroll access check, archive creation, PowerShell upload action, and a 48.6 MB outbound HTTPS flow associated with the PowerShell process.
- Investigated a second endpoint and a `svc_backup` privileged logon while avoiding unsupported claims of confirmed lateral movement, privilege escalation, or actual file exposure.

## Open the investigation

- **[Illustrated incident report (Markdown)](reports/SOC_Incident_Report_001.md)** — includes all eight screenshot exhibits.
- **[Professional incident report (PDF)](reports/SOC_Incident_Report_001_Illustrated.pdf)** — narrative and full-page evidence appendix.
- **[SPL query files](queries/)** — the searches used for detection, dashboarding, and investigation.
- **[Synthetic event data](data/synthetic_security_events.csv)** — source CSV, 19 rows.
- **[All eight original screenshot captures](screenshots/)** — one image per finding or dashboard view.

## Reproduce this lab

1. Use an authorized Splunk trial or lab deployment.
2. Import `data/synthetic_security_events.csv` with source type `csv`, index `main`, host `soc-lab-sim`; verify timestamp extraction from `time_utc` (UTC).
3. Set Splunk Search time range to **All time** (events are dated November 30, 2026).
4. Run the SPL files under `queries/` and compare results with the screenshots.
5. Save the authentication detection as a report; create charts and add them to a four-panel dashboard.
6. Follow the incident timeline and distinguish observations from hypotheses.

## Portfolio skills

Splunk Cloud · SPL searches (`stats`, `eval`, `streamstats`, `sort`, `table`) · Log ingestion · Windows Event IDs 4624 / 4625 / 4672 / 5145 · Dashboard design · Event correlation · Incident triage · Security reporting

## Responsible interpretation

An alert is not proof of compromise. An Event 4672 logon does not establish privilege escalation. A successful Event 5145 check does not prove full file retrieval. A process-associated outbound transfer is not independent verification of the exact data received by the destination. **No real identities, incidents, or attacker hosts are represented by this dataset.**
