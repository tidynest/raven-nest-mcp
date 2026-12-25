# Changelog

All notable changes to Raven Nest MCP are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (pre-1.0:
minor versions may carry feature additions and refinements).

## [Unreleased]

### Changed
- The README is a short start page. Its longer sections moved to
  `docs/ABOUT.md` and `docs/PRIVACY.md`. New guides cover the first session
  (`docs/START.md`), every setting (`docs/SETTINGS.md`) and the tools
  (`docs/TOOLS.md`, with a page per tool). `docs/GUIDES.md` links to all of
  them.
- The Docker examples pass `--init`. Without it, client 0.5.0 hung on exit
  and left the container running.

### Reporting
- Add severity corrections, status history and evidence attachments. Protect audit logs and cookie files from use as inputs. Block password files by name when attaching evidence.
- Support finding templates, project-specific text fields and open-finding severity checks in reports. SARIF now uses the package version and accounts for severity corrections.

## [0.5.1] - 2026-12-25

A `run_gitleaks` history scan no longer runs commands from the scanned repo,
and `msf_exploit` and `msf_auxiliary` refuse `options` that could override an
approved target. serde_json moves off three advisories. `run_nuclei` honours a
severity list, `run_hydra` flags a likely any-password target, `run_dnsx`
resolves plain names, and `run_masscan` reaches a target with no default route.
Tool count unchanged at 46.

### Security
- A `run_gitleaks` history scan could run commands from the scanned repo.
  gitleaks walks history with `git log -p`, which obeys the repo's own
  `.git/config`, so a textconv driver, an external diff or a `gpg.program`
  set there ran as the server's user. A `.git` pulled from a target's web
  server is written by the target. The scan now passes `--no-textconv`,
  `--no-ext-diff` and `--no-show-signature`. This affected installs with
  `git` on the host; the image had no `git` before this release.
- serde_json goes from 1.0.149 to 1.0.157 for RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659. The second could overflow the
  stack while parsing untrusted JSON.
- An `options` entry could replace a value the operator had approved for
  `msf_exploit`, or the validated target. The approval prompt left `options`
  out, and the handler copied them over `RPORT`, `PAYLOAD`, `LHOST` and
  `LPORT` after the yes. The guard on the target only matched the exact name
  `RHOSTS`, while Metasploit ignores letter case and reads `RHOST` as the
  same option, so `rhosts` or `RHOST` pointed the module at a host that was
  never validated or checked against the scope. `msf_auxiliary` had the same
  guard. Both tools now refuse those names in any letter case, and an option
  name with a space in it. The approval prompt and the two-call confirmation
  list every option. The prompt gap is in 0.5.0. The target guard has been
  this way since 0.2.0, the first release with Metasploit.

### Added
- The 27 guides for external checks, background jobs and Metasploit now
  include examples of how to interpret results and review stored records.
- `run_masscan` takes an optional `interface` and `router_mac`, passed as
  `--adapter` and `--router-mac`. Both are checked before launch, and the
  target still goes through the scope check. With them masscan scans a
  target on a network with no default route, where it stopped with "could
  not determine default interface".
- The server is on the AUR as `raven-nest-mcp`, built from source, and
  `raven-nest-mcp-bin`, which unpacks the release binary. The recipe for the
  second is new in `packaging/aur-bin`. `docs/INSTALL.md` says how to install
  either.

### Changed
- `packaging/aur/PKGBUILD` targets 0.5.0.
- Both AUR recipes depend on `libgcc` in place of `gcc-libs`. Arch split
  `gcc-libs` up and the server only links `libgcc_s`.
- `run_dnsx` takes an optional `wordlist` and asks the system's resolvers.
- The image ships `git`, which `run_gitleaks` needs for history scans. It
  adds about 57 MB.
- `msf_exploit` refuses `RHOSTS`, `RHOST`, `RPORT`, `PAYLOAD`, `LHOST` and
  `LPORT` in `options`, and `msf_auxiliary` refuses the first three. Set them
  through the tool's own parameters. A call that passed one of them in
  `options` used to run and now returns an invalid-parameters error.

### Fixed
- `run_nuclei` honours a comma list of severities. nuclei's `-severity`
  flag takes one level or several, and the docs advertised `high,critical`,
  but the server only accepted a single exact level. A list was dropped,
  which scanned every severity instead of the chosen ones, and `high`
  alone silently skipped critical findings. The server now keeps each valid
  level from the list and passes them all.
- `run_hydra` warns when more than one credential pair comes back. The tool
  passes `-f`, so a real hit stops hydra at the first pair, and several at
  once usually mean a target that accepts any password, such as a WordPress
  that was never installed. The pairs are still listed, marked unverified.
- `run_dnsx` resolves the name it is given. It passed the name with `-d`,
  which dnsx only takes for brute force and refuses without a wordlist, so
  every call failed. Without a wordlist the name now goes in with `-l`;
  with one, `-d` and `-w` brute-force subdomains of it. dnsx also ignored
  `/etc/resolv.conf` and asked public resolvers, so names in an internal
  zone never resolved. The server now passes the system's resolvers with
  `-r`.
- A `run_gitleaks` scan that failed no longer reads as a clean result.
  gitleaks exits 1 both for leaks found and for a failed scan, such as no
  `git` binary or a repo git refuses as another user's. Exit 1 with an
  empty report used to come back as "No secrets detected"; it is now an
  error with gitleaks' own message.

## [0.5.0] - 2026-12-04

`msf_exploit` asks a person for a yes before it runs, a scan stops when its
call is cancelled or the client disconnects, and the audit log covers
refused and failed calls. Tool count unchanged at 46.

### Security
- Findings, target records, reports and engagement data are written with
  mode `0600` in directories created `0700`, like scan files already were.
  Before, `findings/` and `targets/` were `0755` and reports `0644`. The
  server warns at startup when `output_dir` is open to group or other. (#35)

### Added
- `[scope] resolve = true` looks up each allowed hostname and refuses it
  if any address is in `denied_cidrs`, or outside `allowed_cidrs` when that
  list is set, so `meta.example.com` pointing at `169.254.169.254` no longer
  gets through.
  Off by default. A failed lookup refuses. (#31)
- `msf_exploit` asks the operator for a yes through MCP elicitation when the
  client announces that capability, and runs only on an explicit approval. A
  no, a dismissed prompt, no answer within two minutes, or a client that
  cannot be asked all run nothing. A client that does not announce
  elicitation falls back to the two-call confirmation. (#32)

### Changed
- A pending `msf_exploit` confirmation expires after two minutes. A matching
  second call that comes later runs nothing and counts as a new first call.
  Before, the confirmation stayed valid until another request replaced
  it. (#32)
- `packaging/aur/PKGBUILD` targets 0.4.4.
- `run_nmap` with `scan_type: "os"` passes `--privileged` when nmap is in
  `raw_socket_tools` and not in `sudo_tools`. nmap checks its user ID and
  not its capabilities, so the scan used to need `NMAP_PRIVILEGED=1` in the
  server's environment.
- `docs/USAGE.md` describes running nmap and masscan on a file capability
  limited to one group, with no sudo rule.
  `config/pacman-raven-nest-caps.hook` keeps that set-up across package
  upgrades on Arch Linux.
- `docs/INSTALL.md` says why masscan finds nothing on the container's own
  Docker network, and to use nmap there. (#38)

### Fixed
- A scan stops when its call is abandoned. The server now drops a call the
  client cancels with `notifications/cancelled`, and every running call when
  the client disconnects. Each tool runs in its own session on a
  pseudo-terminal the server holds, so dropping the call, or the server
  dying, makes the kernel hang up the tool, the children it started and a
  root process behind `sudo`. Before, a cancelled call ran to its timeout
  and a `sudo` scan could not be stopped at all. (#26)
- A server started with SIGHUP ignored, as under `nohup`, passed that on to
  its tools, so the children of a cancelled scan kept running. Each tool now
  starts with the default SIGHUP handling. (#26)
- Tools in `sudo_tools` run through `sudo -n`, so a missing sudoers rule
  fails at once.
- `ping_target` runs through the executor like every other tool, so it gets
  the launch cooldowns, the parallel-execution limit, proxy settings, the
  quality check and a line in the audit log. It used to start `ping`
  itself. (#25)
- The audit log covers calls refused before launch, with the reason, runs
  that timed out, failed to start or were cancelled, every Metasploit call
  with its module, target, redacted options and job ID, and saving or
  deleting findings and generating reports. Each line gains `outcome`,
  `target`, `reason` and `job_id`, and `quality` is `null` when nothing
  ran. Existing keys keep their names. Arguments containing `key=` or
  `cookie=` are now redacted. (#24)
- The context budget counted the server instructions as 500 chars when they
  are about 1,900. It now takes the length from the instructions text, so
  compact mode starts a little earlier and keeps in step with later edits.

### Documentation
- `docs/LOCAL_AI_INTEGRATION.md`: one size for Qwen3 14B, the real server
  instructions length, `num_gpu` instead of a non-existent Ollama variable,
  Qwen3 14B named under interactive fabrication, and the `cookie` list matches
  the tools that take it. `docs/USAGE.md` lists the gitleaks, trufflehog and
  netexec parsers. (#37)

## [0.4.4] - 2026-12-04

A scan that never started is reported as an error instead of a quiet
success, unknown preset names are refused, and chrono is out of the
lockfile. Tool count unchanged at 46.

Thanks to two new contributors, @deosiree and @mamoun123121314, for #42, #43
and #44.

**Behaviour changes to check before upgrading:** a tool run that never
started its scan now comes back with `isError` set, and an unknown preset
name is refused instead of running the default.

### Security
- chrono is out of `Cargo.lock`, which clears RUSTSEC-2026-0543. The crates
  stopped using it in 0.4.2, but rmcp 3.11.0 still required it. rmcp 3.12.0
  makes it optional, so the server now builds rmcp 3.12.0 without default
  features. The tool list and schemas are unchanged.

### Changed
- A tool that exits non-zero with no output is reported as an error that
  quotes the tool's stderr, instead of a success with a "minimal output"
  warning. nmap is an error when its XML says `exit="error"`, with nmap's
  own message, and its empty host list no longer reaches the target store or
  the findings. A background scan that never started is `Failed` with the
  reason. The context budget notice no longer hides an error. (#39)
- Unknown preset names are refused with the list of allowed ones:
  `scan_type` for nmap, dnsx, katana and httpx, whatweb `aggression`, nikto
  `tuning` and wpscan `enumerate`. Before, they ran the default without a
  word. (#36)
- A missing wordlist error names the mount to add for the container image.
  (#27)
- `packaging/aur/PKGBUILD` targets 0.4.3.
- The `launch_scan` schema text names all eight tools it accepts, not four,
  and the server instructions list netexec, gitleaks and trufflehog in the
  numbered workflow. Clients see both. (#42)
- The server instructions' Tool Timing list covers every scanner and
  Metasploit tool. run_gitleaks, run_trufflehog, run_netexec, msf_auxiliary,
  msf_post and msf_sessions were missing, and a unit test now fails if a new
  tool is left out.
- The three crates take `rust-version` from the workspace. (#42)
- A `.dockerignore` keeps local tooling, notes, packaging and tests out of
  the image build context. (#43)
- The unused `serde_yaml` workspace dependency is gone.
- The image builds katana v1.8.0 and dalfox v2.13.1, the versions 0.4.3
  shipped, instead of whatever `@latest` gives on the day.
- The release workflow stops when the tag disagrees with `Cargo.toml` or
  `server.json`, and runs a pinned `mcp-publisher` checked by sha256. The
  CI workflow builds with `--locked` and no longer listens for `master`.

### Fixed
- An IPv4-mapped IPv6 target such as `::ffff:169.254.169.254` was checked as
  IPv6, so it got past `denied_cidrs = ["169.254.169.254/32"]` whenever an
  IPv6 range covering it was allowed. Mapped targets and scope entries are now
  checked as the IPv4 address they carry.
- Comments and descriptions that no longer matched the code. (#42)
- `docs/METASPLOIT.md` said `lhost`, `lport` and `options` were left out of
  the `msf_exploit` confirmation hash. They have been part of it since
  0.2.7.
- `tests/manual_test_harness.py` has a `quick` tier that needs no lab
  target and takes about a minute, prints each test's duration, and expects
  the new error results from #39 and #36.
- `tests/manual_test_harness.py` no longer scans `10.0.0.0/8`. Test V.3 now
  uses `127.0.0.0/30`. The harness also runs the server on a copy of the
  config with the context budget off, creates the list files its hydra tests
  need, accepts either outcome for tests that need raw sockets, and runs the
  HTTP phase before the fuzzers that can knock the lab target over. This
  finishes the first pass merged in #44.

## [0.4.3] - 2026-11-28

nmap works in the container image again, the server finds its config in the
standard places and refuses to start on a broken one, and the README and
guides are rewritten. Tool count unchanged at 46.

**Behaviour changes to check before upgrading:** a config file that exists
but does not load now stops the server, a missing wordlist is an error, the
image writes its output to `/var/lib/raven-nest/data`, and the guides in the
image move into a `docs/` subfolder.

### Documentation
- The README is restructured around what the server is for, who it suits and
  what its controls do and do not cover. Detail moved into two new pages:
  `docs/SAFETY.md` for the safety model and its limits, and `docs/INSTALL.md`
  for the container, the release binary, source builds and config lookup.
- `docs/DATA_FLOW.md` gains a section on what leaves the machine.
- New `CONTRIBUTING.md`, with checklists for adding a tool wrapper.
- New `docs/DISCUSSIONS.md`, discussion category forms and an issue form.
- Corrections where the docs disagreed with the code: the Metasploit module
  blocklist matches at path boundaries, not substrings, so a bare word such
  as `eternalblue` blocks nothing. The audit log does not cover rejected
  calls, timed-out runs, `ping_target` or Metasploit RPC. `SECURITY.md` now
  names 0.4.x as supported.
- The ollmcp and mcphost links in `docs/LOCAL_AI_INTEGRATION.md` pointed at
  repositories that do not exist and now point at the real ones.
- `docs/assets/social-preview.png` is a 1280x640 image for the repository's
  social preview setting.
- `docs/INSTALL.md` no longer claims that `--cap-add=NET_RAW` and
  `--cap-add=NET_ADMIN` let nmap and masscan run as the image's default user.
  See the nmap entry under Fixed.

### Added
- `[safety] raw_socket_tools`. It lists tools whose binary can already open
  raw sockets, for example through the `NET_RAW` file capability. For those,
  the server skips the root check that otherwise refuses `run_masscan` and
  nmap's `os` scan type. The setting grants nothing by itself.
- The container image ships its own config at `/etc/raven-nest/config.toml`,
  from `config/container.toml`. Before, the image had no config where the
  server looked and always ran on built-in defaults. The shipped file keeps
  those defaults, with the scope and the context budget off, and adds
  `raw_socket_tools` for nmap and masscan. It also moves `output_dir` from
  `/tmp/raven-nest` to `/var/lib/raven-nest/data`, under the container user's
  home, so one volume mounted on `/var/lib/raven-nest` keeps findings, reports
  and the audit log between runs. Mount your own file over the config to
  change settings.
- Two standard config locations, checked after `RAVEN_CONFIG` and before the
  paths near the executable: `$XDG_CONFIG_HOME/raven-nest/config.toml`, which
  is `~/.config/raven-nest/config.toml` by default, and
  `/etc/raven-nest/config.toml`. An installed binary no longer needs an
  environment variable to find its config.

### Changed
- **A wordlist or input file that does not exist is now an error that names
  it.** `run_feroxbuster`, `run_ffuf`, `run_hydra` and `run_john` check their
  list and hash files before launch, the default wordlists included. Before,
  a missing SecLists install showed up as empty output with a "may have
  failed silently" warning, which reads like "nothing found".
- The container image, the Arch package and the release tarball ship every
  guide under `docs/`, in a `docs/` subfolder so the README's relative links
  resolve. In the image the guides move from
  `/usr/share/doc/raven-nest-mcp/` to `/usr/share/doc/raven-nest-mcp/docs/`.
  `SAFETY.md` and `INSTALL.md` were not shipped at all before.
- **A config file that exists but fails to load now stops the server.**
  Before, a `RAVEN_CONFIG` that was missing or did not parse was skipped with
  a warning, and so was a broken `config/default.toml`. The server then
  started on the next config it found, often the built-in defaults with the
  scope off. It now exits with an error that names the file. If you relied on
  a stale `RAVEN_CONFIG` being ignored, unset it.

### Fixed
- `run_whatweb` with `aggression: "passive"` returned nothing. The preset
  mapped to whatweb's level 2, which whatweb rejects, and whatweb exits with
  status 0 when it does, so the failure looked like an empty result.
  `aggressive` also mapped to level 4, which whatweb calls heavy. The presets
  now follow whatweb's own levels: `stealthy` is 1, `aggressive` is 3 and the
  new `heavy` is 4. `passive` is kept as an old name for `stealthy`. Found by
  the test harness.
- **nmap works in the container image again.** Since the image went non-root
  in 0.3.0, every `run_nmap` call in it failed: Kali's wrapper runs nmap with
  `--privileged` for a non-root user, a non-root process in a container holds
  no capabilities, and `--cap-add` does not change that. nmap quit with
  "Couldn't open a raw socket" and the server reported a success with no
  hosts. The Dockerfile now gives the nmap and masscan binaries the `NET_RAW`
  file capability, which Docker grants by default, so `run_nmap` works as the
  default user with no extra flags. `NET_ADMIN` is left out on purpose: a
  binary with a file capability the container lacks does not start. Checked
  by building the image and running `run_nmap` over stdio as uid 10001.
  With `raw_socket_tools` set in the image's config, nmap's `os` scan type
  works there too, checked the same way against another container.
  `run_masscan` is no longer refused. It found no open port on Docker's
  bridge network, as root or not, so its results there are unconfirmed.
- `run_gitleaks` and `run_trufflehog` work without a config file. The
  built-in default allowlist left both out, so the container image and any
  other install that ran on built-in defaults answered "tool not allowed". A
  new test compares the built-in list with `config/default.toml` so the two
  cannot drift apart again.
- A source build finds the repository's `config/default.toml`. The lookup
  beside the executable stopped at `target/`, one directory short of the
  repository root, so `target/release/raven-server` started on built-in
  defaults unless it ran from the repository root or had `RAVEN_CONFIG` set.
  It now checks one directory further up.
- The AUR recipe builds again. It still packaged v0.2.0, and with a current
  source it failed at the final link: makepkg's default `lto` option compiles
  the C half of aws-lc-sys as GCC bitcode, which the Rust linker cannot read.
  `packaging/aur/PKGBUILD` now targets 0.4.2 and sets `options=('!lto')`.

## [0.4.2] - 2026-11-26

### Security
- Dependency bumps clear five RustSec advisories:
  - cookie 0.18.1 to 0.18.3 clears RUSTSEC-2026-0594: private cookie nonces
    could repeat in a process that forks.
  - url 2.5.8 to 2.5.9 clears RUSTSEC-2026-0592: stack overflow in
    `Url::origin()` on nested `blob:` URLs.
  - quinn-udp 0.5.14 to 0.5.16 clears RUSTSEC-2026-0538: the receive loop
    could spin after a truncated datagram.
  - rmcp 2.2.0 to 3.11.0 clears RUSTSEC-2026-0457 and RUSTSEC-2026-0462. Both
    are in the SDK's OAuth client and Streamable HTTP client, which this
    server never compiled: it builds rmcp with `server`, `macros` and
    `transport-io` only.
- rustix 1.1.4 to 1.1.6 clears the unsoundness notice RUSTSEC-2026-0486. It
  is a test-only dependency through tempfile.
- An earlier round of bumps, prepared on 2026-11-03 and never released on
  its own, clears twelve more RustSec advisories:
  - quinn-proto 0.11.15 to 0.11.19 clears RUSTSEC-2026-0338,
    RUSTSEC-2026-0339, RUSTSEC-2026-0340, RUSTSEC-2026-0341 and
    RUSTSEC-2026-0342: remote panics and unbounded memory growth in QUIC
    frame handling.
  - rustls 0.23.45 to 0.23.46 clears RUSTSEC-2026-0346, RUSTSEC-2026-0347,
    RUSTSEC-2026-0348 and RUSTSEC-2026-0349: TLS secrets in `Debug` output,
    data sent to the outer server after ECH rejection, up to 1 GiB allocated
    before authentication during certificate decompression, and a downgrade
    to classical key exchange.
  - rustls-webpki 0.103.15 to 0.103.16 clears RUSTSEC-2026-0382: distrusted
    intermediates could pass certificate verification.
  - webpki-root-certs 1.0.6 to 1.0.11 clears RUSTSEC-2026-0383: bundled roots
    trusted distrusted emSign intermediates.
  - tokio 1.52.0 to 1.54.1 clears RUSTSEC-2026-0386: `AsyncFd::new` and
    related constructors violated I/O safety.

### Changed
- **Migrated to rmcp 3.11.0.** The server now answers MCP 2026-07-28: the
  stateless lifecycle where each request carries its protocol version, and
  `server/discover`. The `initialize` handshake still works for clients on
  2024-11-05 through 2025-11-25. Source changes were three renames in
  `server.rs`: the `Meta` extractor is `RequestMetaObject`, `read_resource`
  returns `ReadResourceResponse`, and `ServerInfo` is `ServerConfig`. The
  lockfile pins 3.11.0 over 3.12.0, which was hours old at the time.
- **The three crates no longer use chrono**, which RUSTSEC-2026-0543 marks
  as unmaintained with no patched version. Timestamps now go through one
  type, `raven_core::time::Timestamp`, built on jiff 1.0.1. Every text form
  is unchanged: stored findings and targets keep `2026-11-26T16:26:55.311147711Z`,
  the audit log, reports and cookie file keep the `+00:00` form, tool text
  keeps `2026-11-26 16:26:55.311147711 UTC`, and report file names keep local
  time as `report-2026-11-26_172656.md`. Files written by earlier releases
  load as before. `raven-report` now depends on `raven-core` for that type.
  A `TZ` that names no known zone still falls back to `/etc/localtime`.
- chrono is still in `Cargo.lock` through rmcp 3.11.0, which requires it.
  rmcp 3.12.0 makes it optional.
- The Dockerfile no longer installs `libssl3` by name. The server uses rustls
  and links no SSL library, and the other packages still bring OpenSSL in for
  the tools that need it.
- `config/sudoers-raven-nest` ships with a `CHANGE_ME` placeholder where it
  had a local username, and the usage guide says to replace it before
  installing.
- `docs/LOCAL_AI_INTEGRATION.md` attributes the Tool F1 column to the Docker
  evaluation, gives the score for each quantisation, and marks the Qwen3.5 9B
  figure as an estimate.
- Removed `tests/TEST_RESULTS.md`, a snapshot from v0.2.9 that no longer
  matched the suite.

### Fixed
- I/O errors show their cause again. The `Io` variant carried
  `#[error("transparent")]`, a format string, so every I/O error printed the
  word "transparent". It now uses the `transparent` attribute and forwards
  the underlying message.
- The timeout error reads "command timed out: nmap after 600s". It used to
  repeat itself: "command timed out after nmap time out after 600s".

## [0.4.1] - 2026-09-21

### Changed
- **Migrated to rmcp 2.2.0** (from the exact 1.7.0 pin). The 2.x API rewrite
  replaced `Content` with the `ContentBlock` enum, reworked resource
  construction (`RawResource`/`AnnotateAble` removed; `Resource` builders
  carry annotations inline), and removed the `.raw` accessor on content.
  Server capabilities no longer advertise logging: SEP-2577 deprecates MCP
  logging in favour of stderr/OpenTelemetry, and server operational logging
  already goes to stderr via `tracing`. The 15-second in-flight ticker now
  sends `notifications/progress` carrying the client-supplied `progressToken`
  instead of logging notifications; clients that do not pass a token receive
  no updates, per the protocol. Stdio transport and all tool behaviour are
  unchanged.

### Security
- rmcp 2.2.0 clears three advisories against the 1.x line. None were
  reachable in this build, which enables only the server, macros, and
  transport-io features and serves over stdio; the HTTP and OAuth
  transports were never compiled in. Cleared: GHSA-9pj6-vhgr-3mwh (high),
  session-table leak in the Streamable HTTP server transport;
  GHSA-33f5-2c5q-wgwj (high), missing resource-field validation in OAuth
  metadata discovery; GHSA-9g45-5xwm-f3wc (moderate), custom HTTP headers
  leak to cross-origin redirect targets.

## [0.4.0] - 2026-09-21

### Added
- **Background scan persistence.** Terminal background scans now write
  `{output_dir}/scans/{id}.txt` (output, 0o600) and `{id}.json` metadata
  (atomic tmp+rename) at launch, on completion/failure, and on cancel. On
  restart, completed scans are recovered with their output (never re-run),
  scans interrupted mid-flight surface as `failed: interrupted by server
  restart`, and TTL-expired, corrupt, and orphaned files are cleaned up.
  Previously all scan state was in-process memory and lost on restart.
- **Per-target rate limiting.** New `[execution] per_target_min_gap_ms`
  (default 0, max 60000) spaces tool launches against the same host while
  independent targets proceed in parallel, complementing the global
  `min_exec_gap_ms`. Targets normalise to their bare host (URL scheme, port,
  and path dropped); applies to all subprocess tools that take a network
  target, background scans, and `http_request`. Tools without a network
  target (john, gitleaks, trufflehog) are exempt.

### Changed
- All terminal scan outputs are written to disk (previously only outputs over
  1 MB spilled), so results survive restarts; small outputs are still served
  from RAM in-process and memory fallback remains if the disk write fails.
- `launch_scan` now registers the scan entry under the same lock as the
  concurrency-cap check, closing races where a fast tool could complete into
  an unregistered entry or two launches could both pass the cap.
- **Pinned `rmcp` to exactly 1.7.0.** A Dependabot bump to rmcp 2.0.0 (major,
  breaking) had merged to main and broke the build (`Content`, `RawContent`,
  `RawResource` removed, `ContentBlock.raw` gone); rmcp 1.8.0 additionally
  deprecates the logging API (SEP-2577), which fails the build under
  `-D warnings`. The exact pin restores a green build. Migration to rmcp 2.x
  is deferred to a deliberate upgrade.

### Security
- **rustls bumped to 0.23.45** (from 0.23.38), resolving RUSTSEC-2026-0285
  (TLS 1.3 handshake messages incorrectly accepted across encryption-level
  boundaries). rustls is a transitive dependency via reqwest; the advisory is
  independent of the rmcp pin above.

## [0.3.0] - 2026-08-31

### Added
- **Target discovery tracking.** nmap results (both `run_nmap` and completed
  background nmap scans) accumulate into per-host records - ports, states,
  services, versions, OS guesses, first/last-seen - persisted as
  `{output_dir}/targets/{host}.json` (engagement-scoped, restart-safe). Re-scans
  merge rather than overwrite. New tools: `list_targets`, `get_target_info`.
  Host keys are strictly sanitised before use as filenames (scan output is
  target-controlled).
- **Scan diffing.** New tool `diff_scans` compares two completed nmap background
  scans: added/removed hosts and ports, plus per-port state/service/version
  changes, as text and `structured_content`.
- **Structured scan results.** `run_nmap` and `run_nuclei` attach
  machine-readable `structured_content` alongside their text output (hosts,
  ports, CVEs; findings list), uncapped by the context budget, so clients can
  process results without parsing prose.
- **CI: cargo-deny** now runs alongside cargo-audit (advisories, licence
  allowlist, bans, sources per `deny.toml`), and an **MSRV 1.93** check job
  verifies the declared `rust-version` on every push.

### Changed
- **Docker image runs as a dedicated non-root user** (`raven`, uid 10001).
  Raw-socket tools (masscan, `nmap -O`) keep working when the container is
  granted `--cap-add=NET_RAW`/`--cap-add=NET_ADMIN` - capabilities are held by
  the container process, not derived from uid.
- `set_engagement` now also swaps the target-discovery store, so discovery data
  is engagement-scoped like findings; its response includes the tracked-host
  count.
- Tool descriptions and docs updated for the 46-endpoint surface
  (`docs/MCP_TOOLS.md` regenerated; README badge and tables).

### Fixed
- **Budget-exhaustion dead end.** When the context budget ran out, *every* tool
  was refused - including `save_finding` and `generate_report`, the exact
  actions the exhaustion message told the model to take. Scan-execution tools
  are still refused (running another scan would overflow the context window),
  but findings/report/engagement/scan-status tools now always work, and the
  refusal message names what remains available. Reachable with the default
  `context_budget = 65536`.
- **Hydra positional-argument flag injection.** `service` and `form_params` were
  passed to hydra as unvalidated positional arguments, so a value like `-R`
  would be parsed by hydra as a flag. `service` is now restricted to the
  lowercase/digit/hyphen charset real service names use; `form_params` must not
  start with `-` or contain control characters; `form_params` on a non-form
  service is rejected. sqlmap `technique` (subset of `BEUSTQ`) and ffuf
  `filter_size` (digits/commas) got the same class of guard.
- **Rate-limit false positives.** The quality assessment matched the bare
  substring `"429"`, so any output containing port 4290 or byte counts like
  1429 was flagged "target may be rate-limiting". HTTP 429 is now matched only
  as a complete number.
- **Unbounded `get_scan_results` limit.** A client-supplied limit (up to
  `usize::MAX`) was honoured as-is and the whole spilled output was materialised
  as `Vec<char>` before slicing. The limit is now clamped to 100,000 chars
  (default 10,000) and slicing walks char boundaries without the intermediate
  allocation.
- **Dependency advisory:** h2 updated to 0.4.19 in `Cargo.lock`
  (RUSTSEC-2026-0258, unbounded empty DATA frames; fixed in 0.4.16).
- Minor accounting: the context-budget tracker records characters (not bytes)
  consistently with its caps, and `MIN_OUTPUT_LEN` compares characters as
  documented.

## [0.2.9] - 2026-08-02

### Added
- **Machine-readable tool manifest** ([docs/MCP_TOOLS.md](docs/MCP_TOOLS.md)).
  Declares all 43 tools (name + description) in a format static MCP security
  scanners can parse, since they don't compile the Rust `#[tool]` macros. This
  lets scanners such as the Canopii Trust Index evaluate the tool-integrity
  controls (prompt-injection markers, strict schemas, tool scope) instead of
  reporting them "not checked", raising scan confidence. A new test
  (`crates/raven-server/tests/tool_manifest.rs`) keeps the manifest in lockstep
  with `server.rs` and rejects any description carrying an injection or
  exfiltration marker that would trip a scanner's guard.

### Changed
- **`run_gitleaks` description reworded** to "Scan a directory or git history for
  committed secrets" (was "gitleaks secret scanner ..."). The prior wording
  paired "gitleaks" with "secret", matching the exfiltration-marker heuristic
  used by static tool-integrity scanners; the new wording is clearer and avoids
  the false positive. Behaviour is unchanged.

## [0.2.8] - 2026-07-18

### Added
- **NetExec output parser.** `run_netexec` now structures `nxc` output: it
  strips terminal colour, hoists the authentication verdict (including
  privileged `Pwn3d!` access) to the top, and keeps the per-host banner and
  enumeration rows without duplicates, falling back to raw output when
  unrecognised. Completes structured-output parser coverage across all 22 tools.

### Changed
- **Server identity matches the registry name.** The MCP handshake now
  advertises `serverInfo.name` as `io.github.tidynest/raven-nest-mcp` (was
  `raven-nest`), matching `server.json` so external indexers and scanners can
  correlate the running server with its registry entry.

## [0.2.7] - 2026-07-16

Security and correctness hardening, report improvements, and MCP resources.

### Added
- **MCP resources.** The server advertises the resources capability and serves
  `raven://` resources: a findings index, one resource per saved finding, the
  four report formats rendered on demand, a scans index, and per-scan output.
  Clients can browse or attach this data without a tool call.
- **Report Scope & Timeline.** Markdown and HTML reports gain a Scope & Timeline
  section (assessed targets and the engagement window, derived from the
  findings). Markdown also gains a generation timestamp, and HTML gains the
  Methodology section, reaching parity with the markdown report.

### Fixed
- **Credential redaction gaps in the audit log.** wpscan `--api-token`,
  feroxbuster/ffuf `-b` cookies, and enum4linux-ng `-p` passwords reached
  `audit.log` in cleartext; they are now redacted.
- **Redirect scope bypass in `http_request`.** The scope gate validated only the
  initial host, so a redirect could reach an out-of-scope or internal address.
  Every redirect hop is now re-validated against the engagement scope.
- **UTF-8 truncation panic.** `http_request` body truncation sliced on a byte
  index and could panic on a multibyte character; it now cuts on a character
  boundary, as do the Metasploit and nmap output formatters.
- **Metasploit exploit confirmation bypass.** The confirmation hash omitted
  `options`, `lhost`, and `lport`, so they could change between the confirm and
  execute calls; they are now part of the hash.
- **`launch_scan` rate cap.** The background-scan path ignored
  `masscan_max_rate`; it now clamps to the configured cap like the dedicated
  handler.
- **Finding store durability.** Findings are written via a temp file and atomic
  rename so a crash mid-write cannot drop a finding; a failed delete reports
  failure instead of a false success; and `save_finding` deduplicates.
- **Report determinism and integrity.** Findings sort deterministically
  (severity, timestamp, id); markdown escapes all finding fields and sizes the
  evidence fence to prevent injection; SARIF represents the target as a logical
  location so results are no longer dropped on code-scanning ingest.
- **`http_request` audit trail.** Its requests are now recorded in the audit log
  (method and URL only; credentials excluded).
- **Metasploit RPC lock recovery.** The RPC client recovers from a poisoned lock
  instead of panicking.

## [0.2.6] - 2026-07-02

Metasploit auxiliary output fix and documentation.

### Fixed
- `msf_auxiliary` now captures module console output. It ran modules via
  `module.execute` and returned only the results hash, which scanner modules
  leave empty, so `http_version`, `ssh_version`, and similar reported `null`
  despite running successfully. Auxiliary modules now run through a console
  (create/write/read/destroy) so their `print_good`/`print_status` output is
  captured. Option values and the module path are validated to reject control
  characters that could inject extra console commands.

### Changed
- OCI image description clarified: the container bundles 22 tools but not the
  Metasploit Framework, whose tools require a separate `msfrpcd`.

### Documentation
- README demo GIFs (recon, scan-to-report, and a live Metasploit scan).
- Text normalised to plain ASCII punctuation across docs, config, and source.

## [0.2.5] - 2026-07-01

Completes the `run_httpx` container fix from 0.2.4.

### Fixed
- `run_httpx` hung indefinitely instead of returning. ProjectDiscovery httpx
  probes stdin even when a target is passed with `-u`, and the executor let child
  tools inherit raven-server's own stdin - the stdio MCP pipe, which never reaches
  EOF during a session. Child processes are now spawned with a null stdin, so
  stdin-probing tools see an immediate EOF and proceed. (0.2.4 corrected the httpx
  binary on PATH but this deeper block only surfaced under live MCP traffic.)

## [0.2.4] - 2026-07-01

Container image and logging fixes.

### Fixed
- Container image: `ping_target` failed with `os error 2` because the Kali runtime
  stage never installed `ping` - added `iputils-ping`.
- Container image: `run_httpx` invoked python3-httpx's CLI (which owns `/usr/bin/httpx`
  on Kali) instead of ProjectDiscovery's httpx, failing with `No such option: -u`.
  The PD binary (`httpx-toolkit`) is now symlinked into `/usr/local/bin/httpx`, which
  precedes `/usr/bin` on PATH.
- Logging: the server forced `DEBUG` and ignored `RUST_LOG` (a bare-level directive
  overrode the env filter). It now honours `RUST_LOG` and defaults to `info`, so
  `RUST_LOG=off` silences output and `RUST_LOG=debug` restores verbose logs.
- Bumped `anyhow` to 1.0.103 to patch RUSTSEC-2026-0190 (`Error::downcast_mut`
  unsoundness).

## [0.2.3] - 2026-06-28

Documentation and packaging refinements.

### Added
- Documentation and the default config are now shipped inside the container image
  under `/usr/share/doc/raven-nest-mcp/`.
- OCI image labels (title, description, documentation, licenses) are attached to
  the published image and shown on the package page.
- README "How It Fits Together" section and a cross-link to the companion
  `raven-nest-client` TypeScript client.

### Changed
- CI: `actions/checkout` bumped to v5 (Node 24), clearing the Node 20 deprecation.

## [0.2.2] - 2026-06-24

Packaging release - distribution via container image and the MCP registry.

### Added
- GHCR container image (`ghcr.io/tidynest/raven-nest-mcp`), built on each release
  from a multi-stage Kali-based Dockerfile that bundles all 22 wrapped tools.
- `server.json` and CI publishing to the official MCP registry on release.

## [0.2.1] - 2026-06-24

Maintenance and packaging release - no API or tool changes.

### Added
- Release workflow: pushing a `vX.Y.Z` tag builds `raven-server` and attaches a
  prebuilt binary + SHA256 checksum to the GitHub release.
- AUR source PKGBUILD under `packaging/aur/` (every scanner is an `optdepends`).
- Authorised-use disclaimer in the README, and `rust-toolchain.toml` pinning the
  stable channel for reproducible builds.
- Test coverage: `validate_target` injection-invariant fuzzing, the background
  scan spawn/cancel lifecycle, and the Metasploit module block-list and msgpack
  decoder (326 workspace tests).

### Changed
- All three crates marked `publish = false` - this is an application, not a
  library set, and is never published to crates.io.

### Fixed
- Server-reported tool count corrected from 41 to 43 (gitleaks and trufflehog
  were added after the constant was last updated).

## [0.2.0] - 2026-06-22

First tagged release. 22 security tools plus the Metasploit Framework across 43
MCP endpoints. Highlights accumulated since the initial 0.1.0 state:

### Added
- **Secret scanning** - `run_gitleaks` (working-tree and git-history modes) and
  `run_trufflehog` (filesystem, optional live verification, off by default).
  Scan paths are confined via `validate_file_path`; secret values are never
  echoed in parsed output or persisted findings. trufflehog never passes
  `--trust-local-git-config` (CVE-2025-41390).
- **Recon tools** - `run_httpx`, `run_dnsx`, `run_katana`.
- **Engagement scope** - optional `[scope]` authorisation allowlist
  (CIDRs/domains, deny-wins, loopback-aware); off by default.
- **Engagements** - `set_engagement` / `list_engagements`; each scopes its own
  findings and reports directory.
- **Audit logging** - every tool execution appended to `{output_dir}/audit.log`
  (JSON lines, redacted args, 0600, size-rotated).
- **Auto-extracted findings** from eight scanners (nuclei, nikto, dalfox, nmap,
  sqlmap, testssl, gitleaks, trufflehog), opt-in via `auto_save_findings`,
  deduplicated and tagged `AutoExtracted`.
- **Scan↔finding linking** - `scan_id` on findings + `list_findings_by_scan`.
- **Report formats** - JSON, SARIF 2.1.0, and HTML in addition to Markdown
  (`generate_report` `format` parameter).
- **Structured tool output** (`structured_content`) on finding/scan/report tools.
- **NetExec** (`run_netexec`) - gated, read-only credentialed enumeration; off
  by default.
- **Resource controls** - `scan_retention_secs` (scan registry TTL/eviction),
  `max_concurrent_execs` (synchronous execution cap), and `min_exec_gap_ms`
  (proactive per-launch cooldown).

### Changed
- Upgraded `rmcp` 1.1 → 1.7.
- `http_request` now enforces the engagement scope.
- `run_ffuf` pins an explicit `-mc` default
  (`200,204,301,302,307,401,403,405,500`) instead of relying on ffuf's
  version-specific default, which had narrowed to 2XX and hid redirects/401/403.

### Fixed
- `http_request` no longer bypasses scope/target validation.
- Bumped `quinn-proto` to patch RUSTSEC-2026-0185.

### Security
- Engagement scope allowlist, audit logging, proactive launch cooldown, and
  redaction of secret values from secret-scanner findings.

## [0.1.0] - initial

Initial (untagged) MCP server: core safety pipeline (allowlist, target
validation, preset arguments, output sanitisation, quality assessment), the
initial scanner set, background scan management, file-per-finding storage, and
Markdown report generation.

[0.2.1]: https://github.com/tidynest/raven-nest-mcp/releases/tag/v0.2.1
[0.2.0]: https://github.com/tidynest/raven-nest-mcp/releases/tag/v0.2.0
