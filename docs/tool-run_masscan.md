# Check many ports fast: `run_masscan`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Large bursts of traffic can disrupt services. Raw network access is privileged.

## Reconcile a port observation with inventory

Record the address, port and time together. Ask the asset owner which machine held the address at that time. Keep the assigned service name separate from the observed port.

## When the result is unclear

An empty result does not establish that a host has no open ports. Check whether the job completed and whether network errors were recorded.

**Example:** A port was reported on an address that changed owners overnight. Attribute the observation using the lease history, not the current device name.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Confirm a fast hit before you trust it

masscan finds ports quickly but names no service. Confirm each open port with a service scan before you act on it, and stay in scope. masscan cannot see loopback or Docker bridge addresses, so use nmap for those.

- An open port you did not expect: Confirm the service with [`run_nmap`](tool-run_nmap.md) (`scan_type: Service`).
- A web port: Fingerprint it with [`run_whatweb`](tool-run_whatweb.md).
- Save the confirmed service as a finding, not the raw masscan line.

Next: [Find open ports and services](tool-run_nmap.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_masscan).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
