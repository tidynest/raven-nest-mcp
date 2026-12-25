# List the DNS records of a domain: `run_dnsrecon`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

DNS requests can disclose internal naming conventions to outside resolvers.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_dnsrecon). In the terminal client, `describe run_dnsrecon` prints the fields. `call run_dnsrecon` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Compare stored answers with approved zone records. Check timestamps before treating a difference as a change.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
