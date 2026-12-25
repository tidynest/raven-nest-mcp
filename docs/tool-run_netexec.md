# Read-only checks on one host with a login: `run_netexec`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

The image contains NetExec but Raven disables this integration by default. Even read-only requests generate authentication events.

## Review authentication and access separately

Compare the time and system in the saved result with the identity provider's audit log. Distinguish a successful sign-in from permission to read a resource. Use an account reference rather than a username in shared notes.

## When the result is unclear

A refusal from Raven is not a rejected login at the service. Check which system produced the message before reporting an account problem.

**Example:** The identity provider records a successful sign-in, but the file service denies access. Record the two decisions separately. They do not contradict each other.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Take confirmed access to the next host

netexec reads what one login can reach. Keep it read-only and in scope, and separate a valid login from real access.

- A login that works on more than one host: Record the reach as a finding.
- A readable share or spidered file: Note it, without copying sensitive data into the finding.
- A hash within reach: Hand it to the right people, and crack it only in scope with [`run_john`](tool-run_john.md).

Next: [Crack password hashes](tool-run_john.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_netexec).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
