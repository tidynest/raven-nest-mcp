# Choose and edit server settings

[Guides](GUIDES.md) · [File order](#file-order) · [Permissions](#permissions) · [Output](#output) · [Finding fields](#finding-fields) · [Execution](#execution) · [Network](#network) · [Optional services](#optional-services)

## File order

Raven reads one TOML file at startup. It does not merge files. Restart the client after editing and check the server log for the selected path.

1. `RAVEN_CONFIG` names an explicit file. A missing file here stops startup. The terminal client can set this for a local build automatically.
2. The user file is `$XDG_CONFIG_HOME/raven-nest/config.toml` or, if unset, `~/.config/raven-nest/config.toml`.
3. The system file is `/etc/raven-nest/config.toml`. Docker ships this file. [Copy and mount it read-only](INSTALL.md#2-pass-your-own-config).
4. Raven looks for `config/default.toml` in the executable directory, then up to two directories above it, then in the working directory.
5. If no file is found, the server uses built-in defaults. An invalid selected file is not a request for defaults.

Start with a copy of the complete file for your installation. Keep `[safety]` and `[execution]`. A heading in brackets starts a section. Each setting belongs to the last section above it. Edit an existing key instead of adding it twice. Put text in double quotes, lists in square brackets, and numbers and switches outside quotes. Lines beginning with `#` are comments.

## Permissions

`[scope]` controls which network destinations Raven accepts. An engagement name only groups files. For a practice session that needs no network, use this section in the full file:

```toml
[scope]
enabled = true
allow_localhost = false
allowed_domains = []
allowed_cidrs = []
denied_domains = []
denied_cidrs = []
resolve = true
```

- `enabled` defaults to false. With the section above, the empty allow lists authorise no destinations. This is a request check, not a firewall. Use network isolation if you require offline operation.
- `allow_localhost` defaults to true. This gives loopback a special exception before ordinary deny checks. False removes the exception.
- `allowed_domains` includes the named domains and their subdomains. `denied_domains` excludes names even if a parent domain is allowed.
- `allowed_cidrs` lists IP ranges in address/prefix form. An address or range must fit inside one allowed range. Overlap with `denied_cidrs` blocks it, subject to the loopback exception.
- `resolve` defaults to false. When true, Raven checks the addresses behind permitted names. A failed lookup blocks the request. With no allowed IP ranges, resolved addresses still face the deny list.

Under `[safety]`, `allowed_tools` lists external program names, not MCP endpoint names. `[safety.tool_paths]` maps a program name to a trusted absolute path. It does not install software. `sudo_tools` names programs Raven may start through sudo. `raw_socket_tools` declares existing privileges, not new ones. Leave both empty unless reviewed. The source example and the image differ here.

Keep the server's safety ceilings in place. `sqlmap_max_level` and `sqlmap_max_risk` bound test intensity. `hydra_max_tasks` limits parallel login attempts. `masscan_max_rate` limits packets per second. These limits do not grant permission.

## Output

These keys belong to `[safety]`:

- `max_output_chars` limits retained program text (50000 by default). A positive `context_budget` replaces this fixed limit with a share of the model's available characters. The image uses 0, the source example 65536. Use characters, not tokens.
- `expected_tool_calls` estimates how many replies must fit. The default is 10. A higher estimate leaves less room per reply. See [budget examples](USAGE.md#context-budget).
- `auto_save_findings` defaults to false. Manual notes still work. `auto_save_min_severity` defaults to medium. Levels in ascending order are info, low, medium, high and critical. `auto_save_max_per_scan` defaults to 25. Review saved notes before sharing.

## Finding fields

The development server accepts extra labels on [saved findings](tool-save_finding.md). By default it accepts none. Add these sections once to your active TOML file and restart Raven:

```toml
[findings]
custom_fields = ["business_impact"]

[findings.engagements."demo.project"]
custom_fields = ["business_impact", "owner"]
```

Here all projects accept `business_impact`. Only `demo.project` also accepts `owner`. Quote a project name that contains a dot. A project list replaces the global list. Use `[]` to allow no extra fields for that project.

Use only lowercase English letters, digits and underscores in each field name. A blank name or invalid character stops startup. Each value must be text of at most 1,000 characters. Check the current project if Raven refuses a name.

## Execution

These keys belong to `[execution]`:

- `output_dir` is the server's writable data folder. Docker uses `/var/lib/raven-nest/data`. The source example uses `/tmp/raven-nest`. Temporary storage can disappear. Keep backups private.
- `default_timeout_secs` limits subprocess duration (600 seconds). `[execution.timeouts]` holds per-program overrides in seconds. Some requests set their own timeout. The client has a separate request timer.
- `max_concurrent_scans` limits background jobs (3). `max_concurrent_execs` limits simultaneous foreground program calls (4). These are separate limits.
- `scan_retention_secs` controls how long finished jobs remain available (3600 seconds). It is not a backup policy for reports.
- `min_exec_gap_ms` sets the pause between launches. `per_target_min_gap_ms` adds a pause for the same host. Both use milliseconds, default to 0 and accept at most 60000.

## Network

Under `[network]`, `http_proxy` and `https_proxy` name proxy URLs for the respective traffic. `no_proxy` lists destinations for subprocess proxy exceptions. External programs may ignore these variables. Do not rely on `no_proxy` for Raven's built-in HTTP client. A proxy can see sensitive traffic. These settings are optional.

## Optional services

`[netexec]` and `[metasploit]` each have an `enabled` switch. Both default to false. A listing is not approval. Keep them disabled for ordinary reporting.

For a security review of `[metasploit]`, check `host` and `port` (service location), `ssl` (transport protection), `username` and `password` (sensitive account settings). Never commit a populated file. `max_search_results` bounds returned entries. `max_concurrent_exploits` limits concurrent actions. `blocked_modules` records exclusions. Keep `require_confirmation` on. A prompt does not replace written authorisation.
