# Run a post module on an open session: `msf_post`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

These actions use an existing session and can expose private data.

## Handle a sensitive session record

Identify the approved purpose and what kinds of data the record contains. Restrict the original, record who received it and follow the retention policy. Use a case reference in the report.

## When the result is unclear

An incomplete reply does not establish whether the remote system changed. Ask its owner to compare the change log with the approved work before marking the task complete.

**Example:** A result includes a user's home directory and private filenames. Keep the original with the incident team. The shared finding should describe the data category without naming the user.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Keep post-exploitation inside scope

A post module runs on access you already have. Record what it returns as a finding, and copy no more than the report needs.

- A gathered credential or hash: hand it to the right people, and crack a hash only in scope with [`run_john`](tool-run_john.md).
- System or network detail: save it as a finding against the host.
- A route to another host: confirm it is in scope before you follow it.

Next: [Write a finding](tool-save_finding.md).

## Availability and reference

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#msf_post). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_post).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
