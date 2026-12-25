# Record a fix or reopen a finding: `set_finding_status`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use the development server. The 0.5.0 image does not include this command. In the [active project](tool-set_engagement.md), run `call list_findings`. Replace `ID` in `finding_id=ID` with the full ID of the finding.

Set `status` to `remediated` after confirming a fix. Use `open` if the problem returns. This records your decision. It does not check the fix for you.

`evidence` is a short note. Replace `SCAN_ID` with the full UUID of a retest, or omit `scan_id`. The original scan link stays in place. Each change adds a history entry. Repeating the current status saves nothing, not even a new note. To keep more evidence, [attach a file](tool-attach_evidence.md).

## Command combinations

Choose one line at the Raven prompt.

```text
call set_finding_status finding_id=ID status=remediated
call set_finding_status finding_id=ID status=remediated scan_id=SCAN_ID
call set_finding_status finding_id=ID status=remediated evidence="Review complete"
call set_finding_status finding_id=ID status=remediated evidence="Review complete" scan_id=SCAN_ID
call set_finding_status finding_id=ID status=open
call set_finding_status finding_id=ID status=open scan_id=SCAN_ID
call set_finding_status finding_id=ID status=open evidence="Review complete"
call set_finding_status finding_id=ID status=open evidence="Review complete" scan_id=SCAN_ID
```

Check the saved record with [call get_finding finding_id=ID](tool-get_finding.md). If Raven cannot find it, check the project and ID before trying again.
