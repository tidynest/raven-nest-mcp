# Check for known problems with templates: `run_nuclei`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A match depends on the template and its evidence. Templates may contact external services.

## Assess a template match

A template is a named check. Keep its identifier, the component it concerns and a redacted description of what matched. Treat the supplied severity as an initial estimate.

## When the result is unclear

If the text summary is shortened, do not infer a total from the visible lines. Compare the recorded matches with the affected versions in the vendor notice.

**Example:** A template flags a product by name. The installed package includes a backported fix. Cite the package advisory and keep the original match as reviewed evidence.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Take a template match to its exploit

A template match names a known problem. Save it as a finding, then confirm it before you escalate, in scope. On a small model, save the match first, because the budget tracker trims later output.

- A CVE match with a product and version: read a matching module with [`msf_search`](tool-msf_search.md), then [`msf_module_info`](tool-msf_module_info.md).
- A reflected-input or injection match: confirm it with [`run_dalfox`](tool-run_dalfox.md) or [`run_sqlmap`](tool-run_sqlmap.md).
- A misconfiguration: record it with the evidence line from the match.

Next: [Search for Metasploit modules](tool-msf_search.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_nuclei).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
