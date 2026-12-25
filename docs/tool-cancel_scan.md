# Stop a running job: `cancel_scan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Check the job ID and state first. Cancellation is not deletion. Check status again and treat any partial output as incomplete.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call cancel_scan scan_id=SCAN_ID
```

## Fields

- `scan_id` (required): Full job UUID from `list_scans`.

Next: [Check one job](tool-get_scan_status.md).
