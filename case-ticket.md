# Case ticket LAB-PTC-001

> Authorized, isolated lab exercise on synthetic data. Not client or employment work. All times UTC, date 2026-11-10.

| Field | Value |
|---|---|
| Trigger | Sign-in alert: success after repeated MFA denials for nadia.k (rule in detection/) |
| Entities | nadia.k@lab.example.com, LAB-WS07, 203.0.113.60, portal-login.example.net, examp1e-invoices.example |
| Overall verdict | True Positive, confidence High |
| Severity | High (account and endpoint both affected) |
| Actions taken (Tier 1) | Evidence queried and recorded; case documented. No containment executed |
| Next action | Escalate to Tier 2 with the escalation package; recommendations pending approval |

## Stage 1: Phishing

- **Question:** Was the message malicious?
- **Query:** [01_phishing](queries/01_phishing.kql)
- **Found:** M-1002: look-alike sender domain, SPF fail, DKIM none, DMARC fail, zip attachment, link to portal-login.example.net.
- **Benign explanation checked / ruled out:** M-1001 newsletter passes SPF, DKIM and DMARC: not malicious (**False Positive** as a phishing report).
- **Verdict:** M-1002 **True Positive**, High. Uncertainty: attachment hash and click log are not available.

![01_phishing](evidence/01_phishing.png)

## Stage 2: Identity

- **Question:** Did someone else get into the account?
- **Query:** [02_identity](queries/02_identity.kql)
- **Found:** 4 MFA denials then success from 203.0.113.60 (unfamiliar location).
- **Benign explanation checked / ruled out:** hany.m: 3 wrong passwords then success from the corporate VPN egress, no MFA denial: **Benign Positive**, Medium (user not yet contacted). nadia.k 07:55 office sign-in is normal.
- **Verdict:** nadia.k **True Positive**, High. Uncertainty: password source and MFA approval method unknown.

![02_identity](evidence/02_identity.png)

## Stage 3: Endpoint

- **Question:** Did anything execute?
- **Query:** [03_endpoint_process](queries/03_endpoint_process.kql), [04_endpoint_network](queries/04_endpoint_network.kql)
- **Found:** explorer.exe > wscript.exe > encoded PowerShell > schtasks.exe, with a connection to 203.0.113.60. The encoded command decodes to a harmless lab string (Write-Output).
- **Benign explanation checked / ruled out:** 09:00 PowerShell run by LabInventoryAgent.exe, script in ProgramData, internal destination: **Benign Positive**, Medium (agent not verified against a software inventory).
- **Verdict:** Chain at 08:06 **True Positive**, High. Uncertainty: no later stage payload, task creation event or file events.

![03_endpoint_process](evidence/03_endpoint_process.png)

![04_endpoint_network](evidence/04_endpoint_network.png)

## Stage 4: Cloud

- **Question:** What happened after sign-in?
- **Query:** [05_cloud](queries/05_cloud.kql), [06_correlation](queries/06_correlation.kql)
- **Found:** Forward-and-delete inbox rule at 08:17:30; 12 Finance downloads 08:22:00 to 08:25:40.
- **Benign explanation checked / ruled out:** 10:00 role assignment by it.admin from an internal address with change CHG-LAB-0042: **Benign Positive**, Medium (the change record itself was not opened).
- **Verdict:** Rule and downloads **True Positive**, High. Uncertainty: whether mail was actually forwarded, and file content sensitivity.

![05_cloud](evidence/05_cloud.png)

![06_correlation](evidence/06_correlation.png)
