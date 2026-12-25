# Keep evidence with a finding: `attach_evidence`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use the development server. The 0.5.1 image does not include this command. In the [active project](tool-set_engagement.md), run `call list_findings`. Replace `ID` in `finding_id=ID` with the full ID of the finding.

Give the attachment a new `name`. Use up to 100 letters, digits, dots, underscores or hyphens. Do not start with a dot. Supply exactly one source:

- `content` saves the text you provide. Remove secrets first.
- `source_path` copies an existing regular file inside the server's output directory. Replace `SERVER_PATH` with its full path on the server. In Docker, this means the path inside the container. Relative paths start in the server's working directory.

Each file can be up to 10 MiB. All files for one finding can total 50 MiB. Duplicate names are refused. Raven blocks the audit log, cookie file, `john.log` and names ending in `.pot` or `.potfile`. These checks do not inspect the contents.

Reports link to the files. Keep the `evidence` folder beside the report when copying it. Open untrusted text in a text editor, not a browser.

## Command combinations

Choose one line at the Raven prompt.

```text
call attach_evidence finding_id=ID name=review.txt content="Owner confirmed the change"
call attach_evidence finding_id=ID name=review.txt source_path=SERVER_PATH
```

Check the saved record with [call get_finding finding_id=ID](tool-get_finding.md). If Raven cannot find it, check the project and ID before trying again.
