# Data Flow & Sources of Truth

Single reference for how data moves through Raven Nest and **which module owns
each piece of state**. When two places seem to hold the same fact, the one
listed here is authoritative; the others are caches or views of it.

> Keeping this current: this doc is hand-maintained, not generated. Every row
> cites a `file:line` anchor - when you change one of those sites, update the
> matching row. A generator that parses the source would be the next step *if*
> drift ever becomes a real problem; until then the anchors are enough.

## Contents

- [Request lifecycle](#request-lifecycle)
- [Sources of truth](#sources-of-truth)
- [Auto-saved findings](#auto-saved-findings)
- [What leaves the machine](#what-leaves-the-machine)

## Request lifecycle

A single tool call travels through these layers:

```
MCP client (LLM / raven-nest-client)
  │  JSON-RPC 2.0 over stdio
  ▼
rmcp  ──►  #[tool] handler in raven-server::server   (routing, shared state)
  │            crates/raven-server/src/server.rs
  ▼
tools::<tool>::run(&config, …, req)                  (per-tool module)
  │   1. safety::validate_target(req.target)         syntax + engagement scope
  │   2. build CLI args from the request struct
  │   3. executor::run(&config, …)                   semaphore-gated subprocess
  │        └─ audit::record(...)  ──► {output_dir}/audit.log  (every exit)
  │   4. parse_<tool>(stdout)  ──► structured summary (falls back to raw)
  ▼
CallToolResult  ──►  server::wrap_result  ──►  PentestError → MCP error code
  │
  ├─(the eight auto-save scanners, see below)
  │     extract::auto_save(finding_store, config, tool, target, scan_id, findings)
  │       └─ writes {findings_dir}/{id}.json + updates in-RAM index
  ▼
back to the client as text content (+ structured_content where provided)
```

Background scans take a parallel path: `launch_scan` hands the command to the
`ScanManager`, which runs it in its own task and returns a scan id immediately;
`get_scan_results` reads the stored output later.

## Sources of truth

| Datum | Authoritative owner | Notes |
|-------|--------------------|-------|
| **Configuration** (tool paths, caps, dirs, proxy, scope, netexec, custom finding fields) | `RavenConfig::load_with_fallback()` - [config.rs:573](../crates/raven-core/src/config.rs#L573) | Resolution chain: `RAVEN_CONFIG` env → per-user and `/etc` config files → exe-relative `config/default.toml` → CWD fallback → built-in defaults. A file that exists but fails to load stops the server. Loaded once at startup into an `Arc<RavenConfig>`; every layer borrows it. |
| **Engagement scope** (allowed/denied CIDRs + domains) | `SCOPE` OnceLock - [safety.rs:97](../crates/raven-core/src/safety.rs#L97) | Installed once via `init_scope` at [server.rs:107](../crates/raven-server/src/server.rs#L107) from `config.scope`. Enforced by `validate_target` ([safety.rs:114](../crates/raven-core/src/safety.rs#L114)) on every target-taking tool, including `http_request`. |
| **Execution concurrency** | `EXEC_SEM` OnceLock - [executor.rs](../crates/raven-core/src/executor.rs) | Sized from `max_concurrent_execs`. Foreground tools take a permit in `executor::run`; background scans use `run_unmetered` and are bounded separately by `max_concurrent_scans`. |
| **Launch pacing** | `LAST_LAUNCH` + `PER_TARGET_LAUNCH` statics - [executor.rs](../crates/raven-core/src/executor.rs) | Global gap (`min_exec_gap_ms`) paces every launch; per-host gap (`per_target_min_gap_ms`) additionally spaces launches against the same host (URLs normalised to bare host) while independent hosts run in parallel. Reservation-based under a mutex, lock never held across `.await`; stale reservations pruned on insert. `http_request` shares the same state via `enforce_launch_pacing`. |
| **Audit trail** (what ran, against what, when, how it ended) | `{output_dir}/audit.log` - written by `audit::record` [audit.rs:170](../crates/raven-core/src/audit.rs#L170) | Append-only JSON lines, rotated when oversized. Every subprocess is logged from inside `executor::run_inner` by a drop guard, `RunRecord` ([executor.rs:160](../crates/raven-core/src/executor.rs#L160)), so a timeout, a failed spawn or a cancelled scan still leaves one line. Refused calls are logged once by `call_tool` in [server.rs:1292](../crates/raven-server/src/server.rs#L1292). `http_request`, the Metasploit handlers and the findings and report handlers record their own entries. |
| **Findings** | `FindingStore` - [store.rs](../crates/raven-report/src/store.rs) | On disk: one `{id}.json` per finding under `findings_dir`. In RAM: `HashMap<String, FindingMeta>` index ([store.rs:31](../crates/raven-report/src/store.rs#L31)) - a rebuildable view of the files, **not** a second source. Held by the server as `Arc<RwLock<FindingStore>>` ([server.rs:83](../crates/raven-server/src/server.rs#L83)). |
| **Evidence files** | `FindingStore` through [evidence.rs](../crates/raven-report/src/evidence.rs) | `{base_dir}/evidence/{finding_id}/{name}` (0o600), next to `findings_dir`, so each engagement keeps its own. The finding's `attachments` list says which files belong to it. Written by `attach_evidence`, removed by `delete_finding`. |
| **Discovery data** (hosts/ports/services over time) | `TargetStore` - [targets.rs](../crates/raven-report/src/targets.rs) | On disk: one `{host}.json` per host under `targets_dir` (host keys sanitised before filename use). In RAM: a rebuildable summary index. Fed from the nmap structured parser (both `run_nmap` and completed background nmap scans, deduped per scan id); merges on re-scan, keeping `first_seen`. Swapped with the finding store on engagement switch. |
| **Background scans** (status + output) | `ScanManager` - [scan_manager.rs](../crates/raven-core/src/scan_manager.rs) | Terminal output always written to `{output_dir}/scans/{id}.txt` + `{id}.json` metadata (0o600, atomic rename). Restart recovery in `recover()`: completed scans restored with output, running scans marked failed, TTL-expired/corrupt/orphan files cleaned. Terminal scans evicted after `scan_retention_secs` ([scan_manager.rs](../crates/raven-core/src/scan_manager.rs)). |
| **HTTP session cookies** | `cookie_jar: Arc<reqwest::cookie::Jar>` - [server.rs:91](../crates/raven-server/src/server.rs#L91) | Shared across `http_request` calls only. Subprocess tools (sqlmap, nikto, …) do **not** see it - they take cookies via their own `cookie` parameter. |
| **Context budget** | `self.budget` - used at e.g. [server.rs:330](../crates/raven-server/src/server.rs#L330) | Scales per-tool result caps (`scale_cap`) so output shrinks as the budget tightens. |
| **Reports** | `generate_report`, rendered from `FindingStore` | Reports are a *view* of findings, never a store. Formats: Markdown (default), JSON, SARIF, HTML. |
| **MCP resources** | `resources::list` / `resources::read` - [tools/resources.rs](../crates/raven-server/src/tools/resources.rs) | Read-only `raven://` view over findings, reports, and scans, served from the same `FindingStore` and `ScanManager` the tools use. A view like Reports, never a store. |
| **Tool names + descriptions** | `#[tool(...)]` attributes in [server.rs](../crates/raven-server/src/server.rs) | The MCP handshake derives the tool schema from these. [docs/MCP_TOOLS.md](MCP_TOOLS.md) mirrors them verbatim so static scanners that don't compile Rust can still read the surface; drift is caught by `crates/raven-server/tests/tool_manifest.rs`. The doc is a view, never a second source. |

## Auto-saved findings

Eight handlers auto-extract findings (`nmap`, `nuclei`, `nikto`, `dalfox`,
`sqlmap`, `testssl`, `gitleaks`, `trufflehog`) via `extract::auto_save` at
[server.rs:377](../crates/raven-server/src/server.rs#L377). The two secret
scanners read only location/identifier fields - a secret value never enters a
finding.
Gated by `auto_save_findings` config, deduped on insert, capped per scan. All
other findings are saved explicitly by the client through `save_finding`.
Either way the `FindingStore` is the single owner - auto-save is just one writer.

## What leaves the machine

**In short:**
The server is a local process. It talks to its MCP client over stdin and
stdout and ***opens no listening port***.

It has
- no telemetry,
- no update check,
- no client for any AI provider.

**Its own outbound connections are these three:**

| Connection | When | Source |
|------------|------|--------|
| HTTP requests to the URL you pass | each `http_request` call | [tools/http.rs](../crates/raven-server/src/tools/http.rs) |
| RPC to your `msfrpcd` | only with `[metasploit] enabled = true` | [msf_client.rs](../crates/raven-core/src/msf_client.rs) |
| DNS lookups of target hostnames through the system resolver | only with `[scope] enabled = true` and `resolve = true` | [safety.rs](../crates/raven-core/src/safety.rs) |

**Everything else on the network comes from the wrapped tools**, which are
the stock binaries. They talk to the target, as you would expect.

Some ***also talk to third parties*** as part of their normal work:

| Tool | Third party | When |
|------|-------------|------|
| subfinder | the public data sources it queries about the domain | always, that is how it finds subdomains |
| nmap | the vulnerability database behind the `vulners` script | `scan_type: "vuln"` |
| wpscan | the WPScan vulnerability API | when the call carries `api_token` |
| trufflehog | the service that issued a found secret | when the call sets `verify: true`, off by default |
| nuclei | ProjectDiscovery's servers for out-of-band checks and template updates | with nuclei's stock settings, which the server does not change |
| dnsx, dnsrecon | the DNS resolvers they are configured to use | always |

**How sure is this table?**
- **The first four rows** follow from the arguments the handlers pass.
- **The nuclei and DNS rows** describe how those tools behave by default
  according to their own documentation. The server neither adds to nor
  removes from that.

Check a tool's own docs before relying on this table for a strict engagement,
and ***remove a tool from `allowed_tools`*** if its lookups are not
acceptable.

**Where do the tool results go next?**
That is decided by the MCP client and the model behind it, ***not by the
server***.
- **With a model running on the same machine**, they stay there.
- **With a hosted model**, each tool result is sent to that provider as part
  of the conversation.

See
[LOCAL_AI_INTEGRATION.md](LOCAL_AI_INTEGRATION.md) for the local setup.

If you set `[network] http_proxy`, the subprocess tools and `http_request`
send their traffic through that proxy.
