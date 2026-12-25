# Check the TLS setup of a server: `run_testssl`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Check the findings against the service's own certificate and protocol policy. A report needs the external program to have run, so confirm that before recording a clean result.

## Read an existing certificate review

Compare the service name with the names covered by the certificate. Check the observation date against the validity period. Record certificate expiry, trust and protocol policy as separate questions.

## When the result is unclear

If Raven reports a missing program, no TLS assessment took place. If a certificate record is available, check which endpoint terminated the encrypted connection before assigning the renewal task.

**Example:** The public certificate expires next week, but the application team has already renewed its internal certificate. The gateway owner still needs to confirm the public renewal.

## Check a previous background job

Use `call list_scans` at the Raven prompt. Copy the job ID into `SCAN_ID` below. A launch receipt alone does not confirm the external program started.

```text
call get_scan_status scan_id=SCAN_ID
```

If the state is `Failed`, preserve the error message. If it is `Completed`, [read the saved output](tool-get_scan_results.md) before recording the result.

## Place a TLS weakness in the report

A TLS result is usually a finding on its own, not a pivot. Record it against the service it came from.

- A weak protocol or cipher: save it with the rating line as evidence.
- An expired or untrusted certificate: record the date and the chain.
- A named vulnerability: check whether the service is in scope for a deeper test.

Next: [Write a finding](tool-save_finding.md).

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_testssl).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
