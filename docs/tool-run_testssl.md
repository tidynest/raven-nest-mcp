# Check the TLS setup of a server: `run_testssl`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

The 0.5.0 image contains /usr/bin/testssl. Raven requests testssl.sh, which was absent from the image search path.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#run_testssl). In the terminal client, `describe run_testssl` prints the fields. `call run_testssl` runs it. Add each field as name=value.

## Availability

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

A missing executable is a failed check, not a clean TLS result. Compare existing certificate dates with your renewal records.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
