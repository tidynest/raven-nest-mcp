# List and manage open sessions: `msf_sessions`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Session records can reveal accounts, addresses and access to other machines.

## Audit a session inventory

Compare each saved session reference and observation time with the authorised change window. Record the responsible team and expected end time. Keep addresses and account names in restricted records.

## When the result is unclear

“No active sessions.” describes one service at one moment. It does not show whether a session existed earlier. A connection error is not an empty inventory.

**Example:** A session appears after the approved window. Preserve the timestamp and notify the incident owner. Do not interact with the session to determine who owns it.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Run a post module on a session

A session is access to an authorised system. Keep what you do on it inside the engagement.

- A shell session: run post-exploitation with [`msf_post`](tool-msf_post.md).
- A session you did not expect: stop and check the approval record.
- A finished task: close the session once the work is recorded.

Next: [Run a post module on an open session](tool-msf_post.md).

## Availability and reference

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#msf_sessions). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_sessions).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
