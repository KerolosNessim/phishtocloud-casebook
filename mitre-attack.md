# MITRE ATT&CK mapping

| Technique | Observed behaviour | Evidence | Status |
|---|---|---|---|
| T1566.001 Spearphishing Attachment | Zip attached to look-alike invoice mail | query 01 | Observed |
| T1204.002 Malicious File | User context ran the script from Downloads | query 03 | Observed |
| T1059.007 JavaScript | wscript.exe ran invoice_4471.js | query 03 | Observed |
| T1059.001 PowerShell | Hidden PowerShell child | query 03 | Observed |
| T1027.010 Command Obfuscation | -EncodedCommand | query 03 | Observed |
| T1053.005 Scheduled Task | schtasks /create /sc onlogon | query 03 | Observed (creation command) |
| T1621 MFA Request Generation | 4 denied prompts then success | query 02 | Observed |
| T1078.004 Cloud Accounts | Sign-in and actions from 203.0.113.60 | queries 02, 05 | Observed |
| T1114.003 Email Forwarding Rule | New-InboxRule forwarding outward | query 05 | Observed (rule); forwarding unconfirmed |
| T1564.008 Email Hiding Rules | Rule deletes the original | query 05 | Observed |
| T1530 Data from Cloud Storage | 12 SharePoint downloads | query 05 | Observed |
| Credential theft by the link or script | Password was known to the sign-in source | none | **Unconfirmed** |

**No threat actor attribution is made.**
