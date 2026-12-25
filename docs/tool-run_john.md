# Crack password hashes: `run_john`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Hash files and recovered values are sensitive credentials. The server may retain a john.pot file.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_john). In the terminal client, `describe run_john` prints the fields. `call run_john` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Restrict access to the output directory and backups. Record remediation status instead of passwords.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
