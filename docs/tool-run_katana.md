# Crawl a website for pages and endpoints: `run_katana`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Following links can expose personal data or invoke actions. URLs may contain private tokens.

## Turn a list of links into a page inventory

Separate the site name, path and query text. Keep a private original. For the report, remove personal identifiers and tokens before grouping pages by path.

## When the result is unclear

A link in a document does not prove that the linked page was visited or accessible. Distinguish references from confirmed responses.

**Example:** A page contains many links to the same receipt route with different order numbers. Report one route and omit the order numbers.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_katana).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
