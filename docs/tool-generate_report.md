# Export the current project: `generate_report`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Without a title the server uses `Penetration Test Report`. Markdown is the default. Choose HTML for a browser, JSON for software, or SARIF for compatible code review tools. The reply gives a server path. A Markdown reply without a saved path may mean the write failed. Check the directory before closing Docker.

## At the Raven prompt

```text
call generate_report
```

## Fields

- `format` (optional): markdown, md, html, json or sarif.
- `title` (optional): Short heading. Quote titles containing spaces.

- `fail_on` (optional, development server): Check open findings at or above the chosen rating. Fixed findings stay in the report but do not count toward the threshold. A changed rating takes precedence.

For example, `call generate_report format=html fail_on=high` checks high and critical findings. Read the summary for the count. The CLI can exit successfully even if the threshold is reached. In an MCP app, read `threshold_exceeded` and `matching` in the structured result.

## Command combinations

Choose one line. Replace sample values before running it. Different field orders have the same meaning.

```text
call generate_report
call generate_report title=Review
call generate_report format=markdown
call generate_report format=markdown title=Review
call generate_report format=md
call generate_report format=md title=Review
call generate_report format=json
call generate_report format=json title=Review
call generate_report format=html
call generate_report format=html title=Review
call generate_report format=sarif
call generate_report format=sarif title=Review
```

<details><summary>All 60 combinations with a severity check</summary>

```text
call generate_report fail_on=info
call generate_report fail_on=low
call generate_report fail_on=medium
call generate_report fail_on=high
call generate_report fail_on=critical
call generate_report title=Review fail_on=info
call generate_report title=Review fail_on=low
call generate_report title=Review fail_on=medium
call generate_report title=Review fail_on=high
call generate_report title=Review fail_on=critical
call generate_report format=markdown fail_on=info
call generate_report format=markdown fail_on=low
call generate_report format=markdown fail_on=medium
call generate_report format=markdown fail_on=high
call generate_report format=markdown fail_on=critical
call generate_report format=markdown title=Review fail_on=info
call generate_report format=markdown title=Review fail_on=low
call generate_report format=markdown title=Review fail_on=medium
call generate_report format=markdown title=Review fail_on=high
call generate_report format=markdown title=Review fail_on=critical
call generate_report format=md fail_on=info
call generate_report format=md fail_on=low
call generate_report format=md fail_on=medium
call generate_report format=md fail_on=high
call generate_report format=md fail_on=critical
call generate_report format=md title=Review fail_on=info
call generate_report format=md title=Review fail_on=low
call generate_report format=md title=Review fail_on=medium
call generate_report format=md title=Review fail_on=high
call generate_report format=md title=Review fail_on=critical
call generate_report format=json fail_on=info
call generate_report format=json fail_on=low
call generate_report format=json fail_on=medium
call generate_report format=json fail_on=high
call generate_report format=json fail_on=critical
call generate_report format=json title=Review fail_on=info
call generate_report format=json title=Review fail_on=low
call generate_report format=json title=Review fail_on=medium
call generate_report format=json title=Review fail_on=high
call generate_report format=json title=Review fail_on=critical
call generate_report format=html fail_on=info
call generate_report format=html fail_on=low
call generate_report format=html fail_on=medium
call generate_report format=html fail_on=high
call generate_report format=html fail_on=critical
call generate_report format=html title=Review fail_on=info
call generate_report format=html title=Review fail_on=low
call generate_report format=html title=Review fail_on=medium
call generate_report format=html title=Review fail_on=high
call generate_report format=html title=Review fail_on=critical
call generate_report format=sarif fail_on=info
call generate_report format=sarif fail_on=low
call generate_report format=sarif fail_on=medium
call generate_report format=sarif fail_on=high
call generate_report format=sarif fail_on=critical
call generate_report format=sarif title=Review fail_on=info
call generate_report format=sarif title=Review fail_on=low
call generate_report format=sarif title=Review fail_on=medium
call generate_report format=sarif title=Review fail_on=high
call generate_report format=sarif title=Review fail_on=critical
```

</details>

Next: [List saved findings](tool-list_findings.md).
