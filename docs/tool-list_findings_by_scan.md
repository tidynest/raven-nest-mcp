# Find notes linked to a job: `list_findings_by_scan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use the full scan UUID (an identifier with hyphens). Only linked findings appear. A manually entered note without a scan ID will still appear in the full list.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call list_findings_by_scan scan_id=SCAN_ID
```

## Fields

- `scan_id` (required): Full job UUID from `list_scans`.

Next: [List saved findings](tool-list_findings.md).
