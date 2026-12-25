# Write a finding: `save_finding`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

The five required values describe the issue, impact, affected asset and source. Use `info`, `low`, `medium`, `high` or `critical` for severity. Copy the returned ID. A duplicate may return the existing ID. Keep credentials out of evidence.

## At the Raven prompt

```text
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual
```

## Fields

- `title` (required): Short heading. Quote titles containing spaces.
- `severity` (required): Impact level. Use info for a practice note.
- `description` (required): Explain what you observed.
- `target` (required): Asset the note refers to.
- `tool` (required): Source of the observation. Use manual for your own notes.
- `cve` (optional): Published vulnerability identifier, if known.
- `cvss` (optional): Numeric severity score, conventionally 0 to 10.
- `evidence` (optional): A short, redacted observation.
- `owasp_category` (optional): OWASP risk category, if applicable.
- `remediation` (optional): What the owner should change.
- `scan_id` (optional): Full job UUID from `list_scans`.

## Command combinations

Choose one line. Replace sample values before running it. Different field orders have the same meaning.

<details><summary>Show all optional field sets</summary>

```text
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt" owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt" remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt" owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt" remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt" remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt" owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt" remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt" remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt" owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt" remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt" remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access"
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt" remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual cve=CVE_ID cvss=3.1 evidence="Log excerpt" owasp_category=CATEGORY remediation="Review access" scan_id=SCAN_ID
```

</details>

Next: [List saved findings](tool-list_findings.md).
