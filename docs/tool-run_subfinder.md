# Find subdomains from public sources: `run_subfinder`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

External sources may receive a domain name and return stale records.

## Reconcile a name with an asset register

Keep the name, source if shown and date of observation. Ask the owner whether the name is current, retired or managed by a third party. Keep unresolved ownership separate from confirmed assets.

## When the result is unclear

Public records can outlive a deployment. A name missing from a newer list may simply have dropped out of one data source.

**Example:** An old staging name appears in a certificate record. The retirement record predates the review. Mark the entry historical unless the owner confirms a current deployment.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_subfinder).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
