# Check a web server for common mistakes: `run_nikto`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Web checks can generate alerts or application errors.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_nikto). In the terminal client, `describe run_nikto` prints the fields. `call run_nikto` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Check the affected deployment and vendor guidance. A banner alone may not reflect installed security patches.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
