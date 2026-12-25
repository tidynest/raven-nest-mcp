# Look for cross-site scripting (XSS): `run_dalfox`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Automated input can be stored in an application and shown to other users.

## Distinguish reflected text from a browser security issue

A page can repeat text safely. Record where the text appeared and whether the application encoded it for that part of the page. Ask the developer to check the rendering code.

## When the result is unclear

A reflection alone does not establish that a browser ran code. If the record lacks the rendering context, mark the issue unconfirmed.

**Example:** A search page repeats the visitor's words in a heading. The template renders them as plain text. Document the encoding review instead of reporting confirmed script execution.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_dalfox).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
