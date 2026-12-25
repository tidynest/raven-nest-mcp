# Run an auxiliary module: `msf_auxiliary`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

A module can contact other systems or change their state. The label auxiliary does not mean read-only.

## Reconcile a job receipt with its outcome

Match the time and service record to the approved change. Keep the job reference separate from the final result. A job reference from another service is not a Raven background scan ID.

## When the result is unclear

A disconnected client can leave an uncertain outcome. Ask the service owner to check the final job state. Do not repeat an action just because no reply arrived.

**Example:** The operator has a receipt but no completion record. Mark the outcome pending and name the person responsible for reconciling the service log.

## Review saved notes

If someone saved a finding, open the same engagement. At the Raven prompt, type `call list_findings`. Copy the finding ID, not a job or session ID. Replace `FINDING_ID` below.

```text
call get_finding finding_id=FINDING_ID
```

This reads an existing note. It does not repeat the original action. If no one saved a note, the list cannot reconstruct the original reply.

## Read the result into the chain

An auxiliary module gathers or checks, it rarely opens a session. Take its result to the next step, in scope.

- A confirmed version or login: read a matching exploit with [`msf_module_info`](tool-msf_module_info.md).
- A gathered record: save it as a finding.
- A scanner-style result: confirm it with the matching Raven tool before you act.

Next: [Read about a module and its options](tool-msf_module_info.md).

## Availability and reference

Optional integration. The image does not ship the Metasploit RPC service. Raven disables the integration by default. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#msf_auxiliary). Setup and examples are in the [Metasploit guide](METASPLOIT.md#msf_auxiliary).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
