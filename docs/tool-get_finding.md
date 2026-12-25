# Read one finding: `get_finding`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use a finding ID, not a scan ID. Check the evidence and suggested fix before including the note in a report. If the ID is missing, check your active project.

## At the Raven prompt

Replace the capitalised values with identifiers from your own records.

```text
call get_finding finding_id=FINDING_ID
```

## Fields

- `finding_id` (required): Full record ID from `list_findings`.

Next: [List saved findings](tool-list_findings.md).
