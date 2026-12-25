# Check local files for exposed secrets: `run_trufflehog`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Use a private directory under the server output directory. Default detection does not validate matches with providers, so keep verification off, because live verification can send a candidate credential to an external service. Treat every match as a possible exposure until the owner confirms otherwise.

## Read the result

A match names a detector, a file and the matched span. An unverified match may be a real secret, a test fixture or a false positive, so confirm it before you act. If it is real, contact the owner to rotate the key. A clean run means trufflehog recognised nothing, not that the directory holds no secrets.

```text
call run_trufflehog path=/var/lib/raven-nest/data/project verify=false
```

## When the result is unclear

If Raven reports a missing program or an unreadable path, no scan ran, so record nothing as clean. Keep `verify` off while you triage, and keep candidate values out of shell commands and logs.

## Review saved notes

A confirmed exposure is worth a finding. [Save it](tool-save_finding.md) with the detector and file, not the secret, and track the rotation there.

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_trufflehog).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
