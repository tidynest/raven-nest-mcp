# List and manage open sessions: `msf_sessions`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Session records can reveal accounts, addresses and access to other machines.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#msf_sessions). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_sessions). In the terminal client, `describe msf_sessions` prints the fields. `call msf_sessions` runs it. Add each field as name=value.

## Availability

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Restrict access to the records. Report unexplained active sessions to the incident owner.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
