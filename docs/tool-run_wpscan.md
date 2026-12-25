# Check a WordPress site: `run_wpscan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Plugin and theme names can expose internal details. External advisory lookups may disclose metadata.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_wpscan). In the terminal client, `describe run_wpscan` prints the fields. `call run_wpscan` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Compare saved versions with the site administrator's inventory. Remove API credentials before sharing evidence.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
