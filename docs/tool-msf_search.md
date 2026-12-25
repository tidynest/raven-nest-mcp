# Search for Metasploit modules: `msf_search`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A search result describes a module in a separate service. It is not evidence that a system has a vulnerability.

## Interpret a catalogue result

A catalogue entry describes software in the connected service. Note the module name, advisory reference and catalogue date when available. Compare the advisory with the affected product inventory.

## When the result is unclear

“No modules found.” is a catalogue answer. An unavailable service is a connection error. Neither result says whether a deployed application is secure.

**Example:** The catalogue has an entry for a product your organisation retired last year. Record the inventory decision rather than creating a current exposure.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Availability and reference

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#msf_search). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_search).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
