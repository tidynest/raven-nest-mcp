# Check one job: `get_scan_status`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Look at the state before reading output. A completed job with a small result can include the text here. If you see only the size, request a page. An interrupted job did not finish.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call get_scan_status scan_id=SCAN_ID
```

## Fields

- `scan_id` (required): Full job UUID from `list_scans`.

Next: [Read a page of output](tool-get_scan_results.md).
