# Search for Metasploit modules: `msf_search`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A search result describes a module in a separate service. It is not evidence that a system has a vulnerability.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#msf_search). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_search). In the terminal client, `describe msf_search` prints the fields. `call msf_search` runs it. Add each field as name=value.

## Availability

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Check the advisory date and affected versions before recording a finding.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
