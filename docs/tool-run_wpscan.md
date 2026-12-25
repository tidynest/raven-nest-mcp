# Check a WordPress site: `run_wpscan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Plugin and theme names can expose internal details. External advisory lookups may disclose metadata.

## Check a component against a vendor notice

Identify whether the record refers to WordPress itself, a theme or a plugin. Compare the observed version with the administrator's installed version and the affected range in the notice.

## When the result is unclear

A component with no version is an inventory item. If advisory data was unavailable, do not describe the component as free of known problems.

**Example:** A theme appears in cached page content but is not in the current inventory. Ask the administrator to confirm the deployment date before assigning an update task.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Take a vulnerable component to its advisory

wpscan names plugins, themes and versions. Tie each to an advisory before you act, in scope.

- A plugin or theme with a known issue: Read the advisory, then search for a module with [`msf_search`](tool-msf_search.md).
- A user it enumerated: Keep any login attempt within [`run_hydra`](tool-run_hydra.md)'s task cap.
- A version with no vulnerability data: Add a WPVulnDB token and run it again.

Next: [Search for Metasploit modules](tool-msf_search.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_wpscan).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
