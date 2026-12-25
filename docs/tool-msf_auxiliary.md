# Run an auxiliary module: `msf_auxiliary`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A module can contact other systems or change their state. The label auxiliary does not mean read-only.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#msf_auxiliary). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_auxiliary). In the terminal client, `describe msf_auxiliary` prints the fields. `call msf_auxiliary` runs it. Add each field as name=value.

## Availability

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Record which action was requested and whether it was refused. Do not treat a job number as a successful outcome.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
