# Read-only checks on one host with a login: `run_netexec`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

The image contains NetExec but Raven disables this integration by default. Even read-only requests generate authentication events.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_netexec). In the terminal client, `describe run_netexec` prints the fields. `call run_netexec` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Check account audit logs and approved access records. Never attach credentials to a finding.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
