# Defense outline and challenge questions

## Walkthrough (about 6 minutes)

1. Scope: authorized lab, synthetic data, scenario generated with AI.
2. Order: email, identity, endpoint, cloud, correlation; show each query result.
3. Verdicts, including one False Positive and three Benign Positives.
4. Uncertainty: password source, MFA approval method, actual forwarding, file content.
5. Detection v1 to v2.
6. AI use and the two rejected or corrected claims.

## Challenge questions

**1. Why is hany.m not an attack?** The three failures are wrong passwords, not MFA denials, they come from the corporate VPN egress and no malicious action follows. Confidence stays Medium because the user has not been contacted; an unfamiliar device or a later suspicious action would change it.

**2. The endpoint connection and the sign-in share an address. Could that be coincidence?** It could for a shared hosting address. The verdict does not rest on it alone: the domain also appears in the email, and the sign-in is followed by a forward-and-delete rule.

**3. The encoded command is harmless. Why is it a True Positive?** The verdict rests on the behaviour: a script from a mail attachment started hidden encoded PowerShell, which connected out and issued a persistence command. The decoded content is a lab placeholder.

**4. What did you not check?** Click logs, file hashes, task creation events, message trace after the rule, and the change record for the role assignment.
