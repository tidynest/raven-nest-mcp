# Check which web servers answer: `run_httpx`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A request can reach a shared proxy instead of an application server.

## Read the status and destination together

Record the site name, response status and observation time. A successful response means a page answered. Check whether it was the application, a sign-in page or an intermediary.

## When the result is unclear

A redirect is not the final page. If the destination is missing from the record, leave it unknown. Remove tokens from any saved location header.

**Example:** Several applications show the same page title. The owner confirms it belongs to a shared sign-in service. Record one common gateway, not identical application versions.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_httpx).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
