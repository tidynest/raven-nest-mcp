# Write a finding: `save_finding`

[Guides](GUIDES.md) · [All tools](TOOLS.md)

Always provide `target` and `tool`. Without a template, also give `title`, `severity` and `description`. Use `info`, `low`, `medium`, `high` or `critical` for severity. Copy the returned ID. A duplicate may return the existing ID. Keep credentials out of evidence.

## At the Raven prompt

```text
call save_finding title=Review severity=info description="Check logs" target=demo tool=manual
```

## Templates and extra fields

On the development server, `describe save_finding` also shows `template` and `custom_fields`. These are not available in the 0.5.1 image.

```text
call save_finding target=demo tool=manual template=missing-security-headers
call save_finding target=demo tool=manual template=directory-listing severity=low
call save_finding target=demo tool=manual template=default-credentials custom_fields='{"business_impact":"Delayed review"}'
```

A template supplies a title, severity, description, suggested fix and OWASP category. Your own values take priority. Review the saved text before sharing it. A duplicate with the same tool, target, title and CVE returns the old ID. It does not reopen a fixed issue.

The last example requires [configured fields](SETTINGS.md#finding-fields) and the matching development client. To send the same data in an MCP app, enter this object as the tool arguments:

```json
{"target":"demo","tool":"manual","template":"default-credentials","custom_fields":{"business_impact":"Delayed review"}}
```

## Fields

- `title` (required without a template): Short heading. Quote titles containing spaces.
- `severity` (required without a template): Impact level. Use info for a practice note.
- `description` (required without a template): Explain what you observed.
- `target` (required): Asset the note refers to.
- `tool` (required): Source of the observation. Use manual for your own notes.
- `cve` (optional): Published vulnerability identifier, if known.
- `cvss` (optional): Numeric severity score, conventionally 0 to 10.
- `evidence` (optional): A short, redacted observation.
- `owasp_category` (optional): OWASP risk category, if applicable.
- `remediation` (optional): What the owner should change.
- `scan_id` (optional): Full job UUID from `list_scans`.

## Command combinations

Choose one of the 64 lines below. Replace `SCAN_ID` with a full scan UUID and `CVE_ID` with a published identifier. Replace `CATEGORY` with the risk category. Field order does not matter.

For every line you can also add `custom_fields` once, as shown above. To use a template, add one of the three template names above as `template=NAME`. Keep `target`, `tool` and your chosen optional fields. Keep only the following overrides from the first three fields:

- None
- `title`
- `description`
- `severity`
- `title` and `description`
- `title` and `severity`
- `description` and `severity`
- All three

<details><summary>Show the 64 base combinations</summary>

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
