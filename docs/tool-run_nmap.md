# Find open ports and services: `run_nmap`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Active checks contact systems. Saved records can include network addresses and service versions.

## Compare a host with its previous record

Match the host identifier and observation dates first. Compare the same service on the same transport protocol. A port number alone is not a service identity.

## When the result is unclear

A filtered entry means there was not enough information to tell whether the port was open. If a host is absent from one record, check whether both reviews covered it.

**Example:** A service appears in the later record but the earlier record did not cover that port. Write “first observed on this date”, not “installed on this date”.

## Compare two existing records

At the Raven prompt, use `call list_scans` to find two completed Nmap jobs for the same hosts. Replace `OLDER_ID` and `NEWER_ID` with their IDs. These commands read stored data.

```text
call diff_scans scan_id_a=OLDER_ID scan_id_b=NEWER_ID
call list_targets
```

`scan_id_a` is the baseline. `scan_id_b` is the later observation. To review a [saved host](tool-get_target_info.md), copy its name from the second reply. The host record may include newer information than either job.

## Availability and reference

The Docker image contains the package. A standalone server installation does not include the external program. Seeing a name in the list does not mean the tool is ready or authorised.

The fields, presets and limits are in the [usage guide](USAGE.md#run_nmap).

[Saved findings](tool-list_findings.md) · [Data handling](DATA_FLOW.md) · [Server safeguards](SAFETY.md)
