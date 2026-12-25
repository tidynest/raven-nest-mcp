# Read about a module and its options: `msf_module_info`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A module description explains intended behaviour. It cannot confirm whether a system is affected.

## Read an existing module description

Separate the module's description from direct observations about your environment. Keep the vendor reference and the product versions it covers. Do not infer the installed version from catalogue text.

## When the result is unclear

A missing reference is a gap in the description. If the vendor and catalogue disagree, preserve the publication dates and ask the product owner to reconcile them.

**Example:** The description names a product family but the vendor notice covers only one edition. Check the edition in the asset record before assigning an issue.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Availability and reference

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#msf_module_info). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_module_info).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
