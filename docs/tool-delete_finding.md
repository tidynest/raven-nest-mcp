# Remove a saved finding: `delete_finding`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

This changes the active project. First read the record with `get_finding`. Save a private backup if needed. Check the list again after deletion. Previously exported reports can still contain the note.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call delete_finding finding_id=FINDING_ID
```

## Fields

- `finding_id` (required): Full record ID from `list_findings`.

Next: [Read one finding](tool-get_finding.md).
