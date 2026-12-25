# Check many ports fast: `run_masscan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Large bursts of traffic can disrupt services. Raw network access is privileged.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_masscan). In the terminal client, `describe run_masscan` prints the fields. `call run_masscan` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Review existing results against asset records. Do not infer the application version from a port number.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
