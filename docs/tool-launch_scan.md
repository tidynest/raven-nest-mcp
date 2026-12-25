# Start a scan in the background: `launch_scan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Starting a job can generate traffic after the original request returns. Closing the server interrupts live work.

## Follow a job without losing the result

A job ID is a receipt, not a result. Note the ID and the time. Keep the same server open while the job runs.

## When the result is unclear

`Running` means wait. `Completed` means the process finished, not that every check passed. `Failed` or `Cancelled` means the output may be incomplete.

**Example:** A job was running when the terminal closed. The next session shows a failed job. Mark the review incomplete rather than reporting zero findings.

## Read an existing job at the Raven prompt

Start with `call list_scans`. Copy the job ID in place of `SCAN_ID`. Run the status check first. Read the results after completion.

```text
call get_scan_status scan_id=SCAN_ID
call get_scan_results scan_id=SCAN_ID offset=0 limit=500
call list_findings_by_scan scan_id=SCAN_ID
```

`offset` counts characters to skip. `limit` sets the page size. For the next page, change the offset to 500. The last line lists linked notes, not the job output. An empty list of notes says nothing about whether the job succeeded.

If the output says “scan not found or still running”, [check the status](tool-get_scan_status.md). If the job is missing, check the server, data volume and retention period. To stop a running job, see [cancel a job](tool-cancel_scan.md).

## Read a finished job into the chain

A background job holds the same result as the direct tool. Read it, save the finding, then take the next step from that tool's own page.

- A finished job: read it with [`get_scan_results`](tool-get_scan_results.md), then open that tool's page for the next step.
- A long scan such as an os or vuln scan, nuclei or nikto: background it here instead of waiting.
- A full budget on a small model: save findings before you launch more.

Next: [Read a page of output](tool-get_scan_results.md).

## Availability and reference

Built into the server. Individual jobs may depend on external programs. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#launch_scan).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
