# Read a page of output: `get_scan_results`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Offsets count characters, not lines. Start at zero. The default page holds up to 10000 characters. The maximum is 100000. For consecutive pages of 500, use offsets 0, 500, then 1000. An offset past the end returns no more output.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call get_scan_results scan_id=SCAN_ID
```

## Fields

- `scan_id` (required): Full job UUID from `list_scans`.
- `limit` (optional): Maximum characters to read.
- `offset` (optional): Number of characters to skip.

## Command combinations

Choose one line. Replace sample values before running it. Different field orders have the same meaning.

```text
call get_scan_results scan_id=SCAN_ID
call get_scan_results scan_id=SCAN_ID limit=500
call get_scan_results scan_id=SCAN_ID offset=0
call get_scan_results scan_id=SCAN_ID limit=500 offset=0
```

Next: [Check one job](tool-get_scan_status.md).
