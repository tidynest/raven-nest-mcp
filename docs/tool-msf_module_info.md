# Read about a module and its options: `msf_module_info`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A module description explains intended behaviour. It cannot confirm whether a system is affected.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#msf_module_info). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_module_info). In the terminal client, `describe msf_module_info` prints the fields. `call msf_module_info` runs it. Add each field as name=value.

## Availability

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Compare any advisory references with your software inventory and the vendor's fixed versions.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
