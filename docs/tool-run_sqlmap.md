# Look for SQL injection: `run_sqlmap`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Automated requests can affect application data or database availability.

## Review a database warning with the application owner

Identify the affected application feature and version. Ask the maintainer whether the database query keeps user input separate from the query text. Record that code review without copying database values.

## When the result is unclear

An application error or a slow response alone does not establish SQL injection. Note any incident affecting the database during the observation period.

**Example:** A warning coincides with a database outage. The maintainer confirms the query uses bound parameters. Record the outage and the code review as separate evidence.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Keep an injection point inside scope

A confirmed injection point is a serious finding. Save it, and go no further than the engagement and the risk cap allow.

- A confirmed parameter: Record the type, the DBMS and the payload, without copying data out.
- A deeper test such as reading data or files: Only in scope, and within `sqlmap_max_level` and `sqlmap_max_risk`.
- A page behind a login: Pass the session cookie and test it again.

Next: [Write a finding](tool-save_finding.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_sqlmap).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
