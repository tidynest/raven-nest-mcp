# Review your repository for leaked secrets: `run_gitleaks`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use a private working copy under the output directory. The default reads current files. History mode requires Git and a valid repository. The published 0.5.0 image lacks Git. The source Dockerfile includes it. Do not rely on history results from the older image. Keep redaction on. A tool failure or unreadable repository is not a clean result. If you find a real secret, revoke it before cleaning up the file.

## At the Raven prompt

```text
call run_gitleaks path=/var/lib/raven-nest/data/project
```

## Fields

- `path` (required): Directory visible to the server. Replace the Docker example with your own directory.
- `scan_git_history` (optional): Check committed history instead of current files. Default false.
- `show_secrets` (optional): Default false. Revealing values can expose credentials in output.

## Local checks

Keep sensitive fields out of shell commands. These examples use no credentials.

```text
call run_gitleaks path=/var/lib/raven-nest/data/project show_secrets=false
call run_gitleaks path=/var/lib/raven-nest/data/project scan_git_history=true show_secrets=false
```

Next: [Check local files for exposed secrets](tool-run_trufflehog.md).
