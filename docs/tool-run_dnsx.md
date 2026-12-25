# Look up DNS records: `run_dnsx`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Name resolution may involve third parties and can return different addresses across networks.

## Compare DNS answers

DNS maps names to records. Compare answers for the same name and record type. An A record holds an IPv4 address, an AAAA record holds an IPv6 address and a CNAME names an alias.

## When the result is unclear

A timeout is not a negative answer. A missing record of one type does not rule out records of other types.

**Example:** An inventory lists a service by its alias while the saved answer lists its destination. Keep the relationship rather than counting two machines.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Take a resolved host into probing

A resolved address starts the next step, in scope only.

- A live address: scan its ports with [`run_nmap`](tool-run_nmap.md).
- A web address: probe it with [`run_httpx`](tool-run_httpx.md).
- An MX or TXT record: note it for the report, not a scan.

Next: [Check which web servers answer](tool-run_httpx.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_dnsx).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
