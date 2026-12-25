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

Next: [List saved findings](tool-list_findings.md).
