# Find subdomains from public sources: `run_subfinder`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

External sources may receive a domain name and return stale records.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_subfinder). In the terminal client, `describe run_subfinder` prints the fields. `call run_subfinder` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Confirm ownership with internal records. A subdomain can belong to a separate operator.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
