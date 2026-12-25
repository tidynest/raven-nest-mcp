# Look for SQL injection: `run_sqlmap`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Automated requests can affect application data or database availability.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_sqlmap). In the terminal client, `describe run_sqlmap` prints the fields. `call run_sqlmap` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Review application logs and query parameterisation with the service owner. Do not include production rows in evidence.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
