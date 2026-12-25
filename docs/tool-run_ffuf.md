# Try a list of words in a web address: `run_ffuf`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Repeated requests may change application state. The image does not include wordlists.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_ffuf). In the terminal client, `describe run_ffuf` prints the fields. `call run_ffuf` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Review service logs for errors and rate limits. A different response length alone does not establish a defect.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
