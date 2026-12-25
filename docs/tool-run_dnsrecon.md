# List the DNS records of a domain: `run_dnsrecon`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

DNS requests can disclose internal naming conventions to outside resolvers.

## Review a zone record

A zone is the part of DNS managed together. Group the saved rows by name and record type. Compare the groups with the approved zone export for the review date.

## When the result is unclear

Mail records and name server records can point to providers. Those names do not establish ownership. Treat missing sections in partial output as unknown.

**Example:** Two mail servers have different priorities. The owner confirms that one is the backup. Keep both rows and document their roles instead of removing a duplicate.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Follow a record to the host behind it

Records name hosts and services. Take the in-scope ones to the next step.

- A host record (A or AAAA): Scan it with [`run_nmap`](tool-run_nmap.md).
- A zone transfer that succeeded: Treat the exposure itself as a finding and save it.
- An SRV record: Probe the named service with [`run_httpx`](tool-run_httpx.md).

Next: [Find open ports and services](tool-run_nmap.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_dnsrecon).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
