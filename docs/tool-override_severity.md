# Correct a severity: `override_severity`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use the development server. The 0.5.0 image does not include this command. In the [active project](tool-set_engagement.md), run `call list_findings`. Replace `ID` in `finding_id=ID` with the full ID of the finding.

Use `severity` to set the new rating. Give a nonblank `reason`. All three fields are required. The first line below changes the rating to informational. Pick only one line.

The original rating stays on file. The latest reason and time replace the previous note. The numeric CVSS score does not change. The new rating counts in reports and threshold checks.

## Command combinations

Choose one line at the Raven prompt.

```text
call override_severity finding_id=ID severity=info reason="Owner confirmed impact"
call override_severity finding_id=ID severity=low reason="Owner confirmed impact"
call override_severity finding_id=ID severity=medium reason="Owner confirmed impact"
call override_severity finding_id=ID severity=high reason="Owner confirmed impact"
call override_severity finding_id=ID severity=critical reason="Owner confirmed impact"
```

Check the saved record with [call get_finding finding_id=ID](tool-get_finding.md). If Raven cannot find it, check the project and ID before trying again.
