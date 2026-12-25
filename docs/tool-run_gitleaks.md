# Review your repository for leaked secrets: `run_gitleaks`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use a private working copy under the output directory. The default reads the current files. History mode walks the committed history and needs Git and a valid repository, both of which the image provides. Keep redaction on, and treat a tool failure or an unreadable repository as no result rather than a clean one.

## Read the result

A finding names a file, a rule and a line. The same secret can appear many times across history, so confirm whether it is still live before you act. If it is real, revoke it at its provider first, then clean up the file. A clean run on the current files does not clear the history. Rerun with `scan_git_history` for that.

```text
call run_gitleaks path=/var/lib/raven-nest/data/project
call run_gitleaks path=/var/lib/raven-nest/data/project scan_git_history=true show_secrets=false
```

## When the result is unclear

If Raven reports a missing program or an unreadable repository, no scan ran, so record nothing as clean. Keep `show_secrets` off while you triage. The match, its file and its rule are enough to decide, and the raw value does not belong in shell history or logs.

## Review saved notes

A confirmed secret is worth a finding. [Save it](tool-save_finding.md) with the file and rule, not the secret itself, and track the rotation there.

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_gitleaks).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
