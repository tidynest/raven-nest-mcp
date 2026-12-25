# Tool index

[Guides](GUIDES.md) · [First session](START.md) · [Settings](SETTINGS.md)

[Recon](#recon) · [Crawling](#crawling) · [SMB and AD](#smb-and-ad) · [Credentialed enumeration, off by default](#credentialed-enumeration-off-by-default) · [Vulnerability scanning](#vulnerability-scanning) · [Web fuzzing](#web-fuzzing) · [Exploitation](#exploitation) · [Password cracking](#password-cracking) · [Secret scanning](#secret-scanning) · [TLS](#tls) · [Metasploit, off by default](#metasploit-off-by-default) · [Utility](#utility) · [Background scans](#background-scans) · [Findings](#findings) · [Engagements](#engagements) · [Discovery](#discovery)

At the Raven prompt, enter one line at a time. For a single terminal command, put `bun run index.ts` before `call`. A new process starts a fresh session. Use the prompt for work that depends on a project selection.

In an MCP app, select the tool by name. Enter each field separately, without `call`. For example, `call generate_report format=html` uses the arguments `{"format":"html"}`. In JSON, numbers and switches do not take quotes. Omit unused fields.

A name in the list can still need a separate program or your permission. The Docker image includes the scanners. It does not include wordlists or Metasploit. If you installed only the server, install the programs you need yourself.

For findings, engagements and stored jobs, the guides show command forms. The scanner, login and Metasploit pages focus on interpreting existing results. Each includes an example and a way to review saved records without repeating the action.

## Recon

- [`run_nmap`](tool-run_nmap.md): Find open ports and services
- [`run_masscan`](tool-run_masscan.md): Check many ports fast
- [`run_whatweb`](tool-run_whatweb.md): Identify the technology behind a website
- [`run_httpx`](tool-run_httpx.md): Check which web servers answer
- [`run_subfinder`](tool-run_subfinder.md): Find subdomains from public sources
- [`run_dnsx`](tool-run_dnsx.md): Look up DNS records
- [`run_dnsrecon`](tool-run_dnsrecon.md): List the DNS records of a domain

## Crawling

- [`run_katana`](tool-run_katana.md): Crawl a website for pages and endpoints

## SMB and AD

- [`run_enum4linux_ng`](tool-run_enum4linux_ng.md): List Windows and Samba shares, users and groups

## Credentialed enumeration, off by default

- [`run_netexec`](tool-run_netexec.md): Read-only checks on one host with a login

## Vulnerability scanning

- [`run_nuclei`](tool-run_nuclei.md): Check for known problems with templates
- [`run_nikto`](tool-run_nikto.md): Check a web server for common mistakes
- [`run_wpscan`](tool-run_wpscan.md): Check a WordPress site
- [`run_dalfox`](tool-run_dalfox.md): Look for cross-site scripting (XSS)

## Web fuzzing

- [`run_feroxbuster`](tool-run_feroxbuster.md): Find hidden pages and folders
- [`run_ffuf`](tool-run_ffuf.md): Try a list of words in a web address

## Exploitation

- [`run_sqlmap`](tool-run_sqlmap.md): Look for SQL injection
- [`run_hydra`](tool-run_hydra.md): Try logins against a service

## Password cracking

- [`run_john`](tool-run_john.md): Crack password hashes

## Secret scanning

- [`run_gitleaks`](tool-run_gitleaks.md): Review your repository for leaked secrets
- [`run_trufflehog`](tool-run_trufflehog.md): Check local files for exposed secrets

## TLS

- [`run_testssl`](tool-run_testssl.md): Check the TLS setup of a server

## Metasploit, off by default

- [`msf_search`](tool-msf_search.md): Search for Metasploit modules
- [`msf_module_info`](tool-msf_module_info.md): Read about a module and its options
- [`msf_exploit`](tool-msf_exploit.md): Run an exploit module, after approval
- [`msf_auxiliary`](tool-msf_auxiliary.md): Run an auxiliary module
- [`msf_sessions`](tool-msf_sessions.md): List and manage open sessions
- [`msf_post`](tool-msf_post.md): Run a post module on an open session

## Utility

- [`ping_target`](tool-ping_target.md): Check local connectivity
- [`http_request`](tool-http_request.md): Check a local HTTP service

## Background scans

- [`launch_scan`](tool-launch_scan.md): Start a scan in the background
- [`get_scan_status`](tool-get_scan_status.md): Check one job
- [`get_scan_results`](tool-get_scan_results.md): Read a page of output
- [`list_scans`](tool-list_scans.md): Find background job IDs
- [`cancel_scan`](tool-cancel_scan.md): Stop a running job

## Findings

The development server adds three tools to the 46 in version 0.5.0. Check `list` before using them.

- [`override_severity`](tool-override_severity.md): Correct a severity
- [`set_finding_status`](tool-set_finding_status.md): Record a fix or reopen a finding
- [`attach_evidence`](tool-attach_evidence.md): Keep evidence with a finding

- [`save_finding`](tool-save_finding.md): Write a finding
- [`get_finding`](tool-get_finding.md): Read one finding
- [`list_findings`](tool-list_findings.md): List saved findings
- [`list_findings_by_scan`](tool-list_findings_by_scan.md): Find notes linked to a job
- [`delete_finding`](tool-delete_finding.md): Remove a saved finding
- [`generate_report`](tool-generate_report.md): Export the current project

## Engagements

- [`set_engagement`](tool-set_engagement.md): Choose a project
- [`list_engagements`](tool-list_engagements.md): Find a project

## Discovery

- [`get_target_info`](tool-get_target_info.md): Read a saved host record
- [`list_targets`](tool-list_targets.md): Review saved hosts
- [`diff_scans`](tool-diff_scans.md): Compare stored results
