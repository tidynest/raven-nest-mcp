# List Windows and Samba shares, users and groups: `run_enum4linux_ng`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Results may contain private account names, group memberships and share names.

## Review a share or group record

Separate the name of a shared folder from its permissions. A listing shows that a name was visible. Use the owner's access policy to establish who should have access.

## When the result is unclear

A section marked access denied does not mean there are no users or groups. Record that part of the review as unavailable.

**Example:** A finance folder appears in a listing. The permission record restricts it to the finance group. Visibility alone is not evidence that everyone can read the files.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Take shares and users to a credentialed check

Shares, users and policy set up the next step on an internal test. Save what you found before you authenticate, and stay in scope.

- A readable share: note its path and what it held as a finding.
- A user list with a login that is in scope: check access across the host with [`run_netexec`](tool-run_netexec.md).
- A weak password policy: record it, and keep any login attempt within [`run_hydra`](tool-run_hydra.md)'s task cap.

Next: [Read-only checks on one host with a login](tool-run_netexec.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_enum4linux_ng).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
