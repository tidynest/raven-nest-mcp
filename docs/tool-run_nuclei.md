# Check for known problems with templates: `run_nuclei`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A match depends on the template and its evidence. Templates may contact external services.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_nuclei). In the terminal client, `describe run_nuclei` prints the fields. `call run_nuclei` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Record the template identifier and compare the affected component with the vendor advisory. Review false positives before escalation.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
