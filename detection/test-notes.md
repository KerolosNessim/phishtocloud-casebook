# Detection: success after repeated MFA denials

Scope: lab data only, run in Azure Data Explorer. Written as Sentinel-style KQL; **not deployed to a Sentinel workspace**.

| Version | Logic | Matches | Checked against raw events |
|---|---|---|---|
| [v1](rule_v1.kql) | 3+ failed sign-ins then success | 2: nadia.k, hany.m | hany.m is a false positive (3 wrong passwords, corporate VPN) |
| [v2](rule_v2.kql) | 3+ MFA denials then success | 1: nadia.k | 4 denials 08:11:05-08:13:10, success 08:14:02 |

Tuning: count only result 500121 (MFA denied). The VPN address was not allowlisted, so an MFA attack through it would still match. In this lab 500121 stands for a user denial; in real Entra ID logs also check the result description.

Limitations: password-only attacks are not covered; the 30-minute bin can split a sequence at :00 or :30; very small test set.

Production settings (proposed): SigninLogs (UserPrincipalName, IPAddress, ResultType), every 10 minutes, 30-minute lookback, severity High, entities Account and IP.

![v1](../evidence/rule_v1.png)

![v2](../evidence/rule_v2.png)
