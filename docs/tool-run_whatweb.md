# Identify the technology behind a website: `run_whatweb`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Technology labels can describe a gateway or cache rather than the origin service.

## Check a technology label

Separate the product name from any guessed version. Compare both with the release inventory for the application and its proxy. Note which component supplied the evidence.

## When the result is unclear

Two different server names may describe two parts of the same request path. Keep both observations until the owner identifies the source.

**Example:** A page still displays an old product name after an upgrade. If the deployment record confirms the upgrade, record stale branding rather than an unpatched package.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Follow the technology to a focused scan

A technology label points to the right next tool. Save the product and version as a finding before you pivot.

- WordPress: scan it with [`run_wpscan`](tool-run_wpscan.md).
- A named product and version: check it with [`run_nuclei`](tool-run_nuclei.md), or search for a module with [`msf_search`](tool-msf_search.md).
- A login form or application: map its pages with [`run_katana`](tool-run_katana.md).

Next: [Crawl a website for pages and endpoints](tool-run_katana.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_whatweb).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
