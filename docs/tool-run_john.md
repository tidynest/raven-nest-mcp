# Crack password hashes: `run_john`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Hash files and recovered values are sensitive credentials. The server may retain a john.pot file.

## Report a password audit without exposing passwords

Keep the audit file and any recovered values in restricted storage. Report affected account counts and remediation status. Give the identity team a private case reference for individual records.

## When the result is unclear

A result may include work saved from an earlier session. An unreadable input file is a failed audit. A completed audit with no recovery is not proof of password strength.

**Example:** An old result appears again in a later review. The identity team confirms the password changed between the two dates. Do not count it as a new exposure without evidence.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Place a cracked hash where it belongs

A cracked password is sensitive. Report the audit result without exposing the password, in scope.

- A hash that cracked: Record that it cracked and how fast, not the plaintext.
- A login that is in scope to use: Check its reach with [`run_netexec`](tool-run_netexec.md).
- An uncracked set: Note the method and the wordlist, then move on.

Next: [Read-only checks on one host with a login](tool-run_netexec.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_john).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
