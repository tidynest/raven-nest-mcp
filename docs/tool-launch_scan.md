# Start a scan in the background: `launch_scan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Starting a job can generate traffic after the original request returns. Closing the server interrupts live work.

## How to use it

The fields, presets and limits are in the [usage guide](USAGE.md#launch_scan). In the terminal client, `describe launch_scan` prints the fields. `call launch_scan` runs it. Add each field as name=value.

## Availability

Built into the server. Individual jobs may depend on external programs. Seeing a name in the list does not mean the tool is ready or authorised.

## Reviewing evidence

Check the job list before closing the session. Record any interrupted jobs separately from completed results.

Keep the original record private. See [data handling](DATA_FLOW.md) and [server safeguards](SAFETY.md).
