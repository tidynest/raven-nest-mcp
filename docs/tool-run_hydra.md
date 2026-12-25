# Try logins against a service: `run_hydra`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Repeated authentication attempts can lock real users out. Wordlists are not bundled.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_hydra). In the terminal client, `describe run_hydra` prints the fields. `call run_hydra` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Use identity-provider logs to investigate unexpected attempts. Remove any credentials from exported evidence.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
