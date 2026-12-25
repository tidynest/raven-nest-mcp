# Try logins against a service: `run_hydra`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Repeated authentication attempts can lock real users out. Wordlists are not bundled.

## Handle a possible login exposure

Treat any apparent password as sensitive. Do not paste it into a finding or try it again. Ask the identity team to compare the event time with sign-in logs and follow its credential rotation policy.

## When the result is unclear

Distinguish rejected sign-ins, lockouts and connection failures. If the service log disagrees with a reported success, leave the result unconfirmed.

**Example:** The output claims a successful login but the identity log records only a maintenance response. Note the discrepancy and refer it to the account owner without sharing the password.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Hand a valid login to the right people

Treat any apparent password as sensitive. Do not paste it into a finding or try it again. Keep attempts within the task cap, in scope.

- A valid login: record the account and service, not the password, and tell the identity team.
- A login that is in scope to use: check its reach read-only with [`run_netexec`](tool-run_netexec.md).
- A lockout risk: stop, and note the account policy.

Next: [Read-only checks on one host with a login](tool-run_netexec.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_hydra).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
