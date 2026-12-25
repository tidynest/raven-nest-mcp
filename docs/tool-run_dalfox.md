# Look for cross-site scripting (XSS): `run_dalfox`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Automated input can be stored in an application and shown to other users.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_dalfox). In the terminal client, `describe run_dalfox` prints the fields. `call run_dalfox` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Review the affected rendering context. Document the encoding fix without copying live test input into a report.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
