# Find hidden pages and folders: `run_feroxbuster`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Automated requests can create load. The image does not include wordlists.

## Classify a web response

Group saved entries by status, page title and approximate size. Check the site's error page policy. Some applications return a normal success status for a page that says nothing was found.

## When the result is unclear

If the job failed before it read its input file, there are no results to assess. Record the missing input separately from the site's behaviour.

**Example:** Several paths returned the same page. The site owner confirms it was the default error screen. Do not count each line as a separate exposed resource.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Follow a found path to its content

A status code and a path are a lead. Open the ones that matter, in scope.

- A 200 on an unexpected path: read it with [`http_request`](tool-http_request.md).
- A 401 or 403: note the protected path, it marks something worth access.
- An admin or upload page: crawl on from it with [`run_katana`](tool-run_katana.md).

Next: [Check a local HTTP service](tool-http_request.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_feroxbuster).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
