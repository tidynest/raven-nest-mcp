# Check a web server for common mistakes: `run_nikto`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Web checks can generate alerts or application errors.

## Separate web server warnings from confirmed issues

Group repeated messages by the affected response and configuration setting. Compare each with the site's intended policy. Note whether the response came from a proxy or the application.

## When the result is unclear

A warning about a missing header applies to the response observed. It does not show that the header is absent from every page.

**Example:** A warning concerns an error page served by a gateway. Send the issue to the gateway owner and identify the response type in the report.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Confirm a web server warning

nikto flags common mistakes, some of them guesses. Confirm each one before it becomes a finding, in scope.

- A named file or path: open it with [`http_request`](tool-http_request.md) to see whether it exists.
- An outdated server banner: check the version with [`run_nuclei`](tool-run_nuclei.md), or search for a module with [`msf_search`](tool-msf_search.md).
- An injection hint: test it with [`run_sqlmap`](tool-run_sqlmap.md) or [`run_dalfox`](tool-run_dalfox.md).

Next: [Check a local HTTP service](tool-http_request.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_nikto).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
