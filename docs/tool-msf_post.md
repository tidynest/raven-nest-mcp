# Run a post module on an open session: `msf_post`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

These actions use an existing session and can expose private data.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#msf_post). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_post). In the terminal client, `describe msf_post` prints the fields. `call msf_post` runs it. Add each field as name=value.

## Availability

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Treat returned content as restricted. Keep credentials and personal information out of reports.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
