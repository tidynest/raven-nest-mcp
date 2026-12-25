# Compare stored results: `diff_scans`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use two completed Nmap records for the same hosts. A is the earlier result and B the later one. Read additions and removals in that order. Different coverage can look like a change. Check the original records before drawing conclusions.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call diff_scans scan_id_a=OLDER_ID scan_id_b=NEWER_ID
```

## Fields

- `scan_id_a` (required): Earlier completed job ID.
- `scan_id_b` (required): Later completed job ID.

Next: [Find background job IDs](tool-list_scans.md).
