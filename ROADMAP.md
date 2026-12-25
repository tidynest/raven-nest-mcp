# Roadmap

Server-side additions for `raven-nest-mcp`. Client roadmap in the client repo.
Ordered by impact. Unchecked = not started.

---

### High Priority

- [x] **Auto-finding extraction from scan output** - *shipped for nmap, nuclei, nikto, dalfox, sqlmap, testssl, gitleaks and trufflehog, opt-in via `[safety] auto_save_findings`.*
  Extend existing tool parsers to optionally emit structured findings alongside text. Nuclei already tags severity (`[info]`/`[critical]`), nikto flags warnings, nmap identifies vulnerable services. Connect parsers to the finding store with a confidence threshold to filter noise.
  *Affected crates:* `raven-core` (parsers), `raven-report` (store)

- [x] **Target scope management**
  `[scope]` config section with allowed CIDRs, domains, URLs. Gate `validate_target()` against the scope allowlist before every tool invocation. Reject out-of-scope targets with a clear error. Critical for professional engagements.
  *Affected crates:* `raven-core` (config, validation)

- [x] **Scan-to-finding linking**
  Optional `scan_id: Option<Uuid>` on `SaveFindingRequest`. Link findings to their source scan. Enables "show all findings from scan X" and better report traceability.
  *Affected crates:* `raven-report` (finding model, store)

- [x] **Engagement / project management** - *shipped in lean form: filesystem-scoped engagements via `set_engagement` (creates on first use) + `list_engagements`; each scopes its own findings + reports subdir. No separate timeline/client-info metadata.*
  Named engagements with scope, timeline, client info, notes. Each engagement scopes its own output directory, findings, and reports. New tools: `create_engagement`, `switch_engagement`, `list_engagements`.
  *Affected crates:* `raven-core` (new manager), `raven-report` (scoped store)

### Medium Priority

- [x] **Additional report formats (SARIF, JSON, HTML)**
  SARIF for CI/CD and vulnerability management platforms. JSON for programmatic use. HTML for standalone distribution. Finding data model is already structured - mostly serialisation.
  *Affected crates:* `raven-report`

- [x] **Finding deduplication**
  Detect same title + target + tool before saving. Warn or merge. Keeps reports clean during iterative scanning.
  *Affected crates:* `raven-report` (store)

- [x] **Target discovery tracking** - *shipped: `raven-report::targets::TargetStore` (file-per-host, merge-on-rescan, engagement-scoped) fed from nmap scans; new tools `get_target_info` + `list_targets`.*
  Persist discovered hosts, ports, services, technologies across scans. Structure: `target -> [{port, service, version, source_scan}]`. New tools: `get_target_info`, `list_targets`.
  *Affected crates:* `raven-core` or new crate

- [x] **Scan diffing** - *shipped: `diff_scans` compares two completed nmap background scans (added/removed hosts and ports, state/service/version changes), text + `structured_content`.*
  Compare two scans of the same target. Return added/removed ports, services, vulnerabilities. New tool: `diff_scans`.
  *Affected crates:* `raven-core` (scan manager)

- [x] **Background scan persistence** - *shipped: terminal scans write `{output_dir}/scans/{id}.txt` + `{id}.json` metadata (0o600, atomic); on restart, completed outputs are recovered as-is (never re-run), running scans surface as `failed: interrupted by server restart`, and TTL-expired/corrupt/orphan files are cleaned up.*
  Serialise scan state to disk. On restart, recover completed scan outputs (not re-run, but preserve results). Currently all scan state is in-process memory.
  *Affected crates:* `raven-core` (scan manager)

- [x] **Structured scan results** - *shipped for nmap + nuclei via MCP `structured_content` (hosts/ports/CVEs; findings list), uncapped by the context budget. Other parsers can follow the same pattern.*
  Return parsed results as JSON alongside human-readable text. Client can filter/sort without re-parsing. e.g. nmap returns `{hosts: [{ip, ports: [{port, state, service}]}]}` plus the text output.
  *Affected crates:* `raven-core` (parsers, tool handlers)

### Lower Priority

- [ ] **Custom tool registration via config**
  `[tools.my_script]` with command template, timeout, and parser hint. Add tools without recompiling.
  *Affected crates:* `raven-core` (config, tool dispatch)

- [ ] **Webhook notifications**
  Fire webhooks on critical/high findings. Integrates with Slack, Discord, or custom alerting.
  *Affected crates:* `raven-report`

- [x] **Evidence attachment** - *in development: `attach_evidence` stores text or a copy of a file from `output_dir` under `evidence/{finding_id}/`. Markdown and HTML reports link to the files, and deleting a finding removes them.*
  Link HTTP responses, screenshots, or files to findings. Store in `{output_dir}/evidence/{finding_id}/`.
  *Affected crates:* `raven-report`

- [ ] **Vulnerability database integration**
  CVE lookup from NVD. Auto-populate CVSS, description, remediation when a CVE ID is provided.
  *Affected crates:* `raven-core` or new crate

- [x] **Finding templates** - *in development: `save_finding` takes a `template`, one of `directory-listing`, `missing-security-headers` or `default-credentials`. Fields given in the call win over the template.*
  Pre-built descriptions for common vulnerabilities (directory listing, missing headers, default creds). Operator selects template, fills in target specifics.
  *Affected crates:* `raven-report`

- [ ] **Export to external platforms**
  Push findings to Defect Dojo, Jira, GitHub/GitLab Issues via their APIs.
  *Affected crates:* new crate or `raven-report`

- [x] **Rate limiting per target** - *shipped: `per_target_min_gap_ms` spaces launches per host (reservation-based cooldown in `executor`, shared by sync tools, background scans, and `http_request`), while independent hosts proceed in parallel. URLs normalise to their host; the earlier global `min_exec_gap_ms` remains as a process-wide floor.*
  Cap requests/second to individual targets for HTTP-based tools. masscan also has its own packet-rate cap.
  *Affected crates:* `raven-core`

- [ ] **CI/CD mode support** - *in development: `generate_report` writes SARIF and takes `fail_on`, then says in `structured_content` whether an open finding is at that severity or worse. The CLI prints the result but does not change its exit code.*
  Non-interactive execution, SARIF output, exit code based on finding severity. Server-side support for the client's `ci` mode.
  *Affected crates:* `raven-server`, `raven-report`

---

### Future / Potential

Ideas that may become relevant as the project matures.

- [x] **Finding severity override** - *in development: `override_severity` takes a new severity and a reason. The original severity stays on the finding, and every report format shows both.*
  Pentester overrides auto-extracted severity with justification. Store original + overridden severity and reason. Included in reports as analyst notes.
  *Affected crates:* `raven-report` (finding model)

- [x] **Remediation tracking** - *in development: `set_finding_status` marks a finding remediated or open and keeps every change with its time, evidence and scan ID. Reports show the evidence before and after. The caller runs the retest with the original tool.*
  Mark findings as "remediated" with timestamp. Re-run the original tool to verify. Confirm fixed or reopen. Enables retest reports with before/after evidence.
  *Affected crates:* `raven-report` (finding lifecycle)

- [x] **Custom finding fields** - *in development: the operator declares names under `[findings]` in the config, with a list per engagement if needed. `save_finding` takes them in `custom_fields`, and every report format shows them.*
  Engagement-specific metadata on findings (`business_impact`, `affected_users`, `data_classification`). Configurable per engagement, included in reports.
  *Affected crates:* `raven-report` (finding model)

- [ ] **Scan scheduling**
  Cron-like scheduling for recurring scans. Run nuclei nightly against target list, diff against previous results, alert on new findings.
  *Affected crates:* `raven-core` (new scheduler)

- [ ] **Team collaboration**
  Multiple operators sharing a findings store. Move from file-per-finding to a shared database (SQLite or Postgres). Conflict resolution for concurrent edits.
  *Affected crates:* `raven-report` (storage backend)

- [x] **Engagement timeline / audit log** - *shipped: append-only `{output_dir}/audit.log` records every tool invocation with redacted args, timestamp and outcome, including refused calls, Metasploit calls, findings changes and reports.*
  Record every action: scans launched, findings saved, reports generated, with timestamps. Exportable for evidence of methodology in compliance audits.
  *Affected crates:* `raven-core` (new audit module)

- [ ] **Network topology model**
  Build a structured model of the target network from scan results: hosts, ports, services, routes, trust relationships. New tools: `get_topology`, `get_host_profile`.
  *Affected crates:* `raven-core` or new crate
