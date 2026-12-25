# Safety model

This page says what the server
- stops,
- gates,
- caps,
- writes down.

It also shows where its protection ends.

Every statement here was checked against the source, and each section names
the file to read if you would like to check it yourself.

**In short:**
The model never writes a command line. It picks a tool and
fills in typed fields. The server builds the argument list, runs the binary
directly with no shell in between, and records what ran.

## Contents

- [What happens to one tool call](#what-happens-to-one-tool-call)
- [Always on](#always-on)
- [Off until you turn it on](#off-until-you-turn-it-on)
- [Capped](#capped)
- [Engagement scope](#engagement-scope)
- [Metasploit](#metasploit)
- [NetExec](#netexec)
- [Audit log](#audit-log)
- [Files on disk](#files-on-disk)
- [What this does not protect you from](#what-this-does-not-protect-you-from)
- [Hardening checklist](#hardening-checklist)

## What happens to one tool call

1. **The MCP layer deserialises the arguments into a request struct**. Every
   struct ***rejects unknown fields***, so a made-up parameter is an error and never
   reaches a tool.
2. **The handler** ***validates the target and any other free-text field***.
3. **The handler builds the argument list** from ***presets and typed
   values***.
4. **`executor::run_inner` checks the allowlist**, waits for any configured
   cooldown, and starts the binary with `tokio::process::Command`. There is
   ***no `sh -c` anywhere in the workspace***.
5. **The child runs under a timeout**. Its stdin is closed, and it is
   ***stopped if the call is cancelled or the client disconnects***. See
   [When a call is abandoned](#when-a-call-is-abandoned).
6. **The server truncates the output**, parses it into a summary where a
   parser exists, strips ANSI codes, and ***fits it to the context budget***.
7. **The executor** ***appends one line to the audit log***, however the run
   ended. A call refused at any earlier step gets a line too, written where
   the server routes the call.

**Source:**
- `crates/raven-core/src/executor.rs`,
- `crates/raven-core/src/leash.rs`,
- `crates/raven-core/src/safety.rs`,
- `crates/raven-server/src/server.rs`.

### When a call is abandoned

A scan stops when nobody is waiting for it any more:

| What happened | What the server does |
|---|---|
| The client sent `notifications/cancelled` for the call | drops the call at once, which stops its process |
| The client closed the connection or exited | finishes sending replies for up to 5 seconds, then drops every call still running and exits |
| `cancel_scan` on a background scan | aborts the scan's task, which stops its process |
| The server was killed, even with `SIGKILL` | nothing, the kernel stops the processes |

**How the process is stopped:**
- **Each tool runs as the leader of its own session**, on a pseudo-terminal
  that only the server holds open.
- **When the call is dropped or the server dies, the terminal closes**. The
  kernel then sends `SIGHUP` to that session, which reaches the tool and the
  children it started.
- **A tool behind `sudo` is covered too**. The server may not signal a root
  process, and the kernel's hangup needs no permission. `sudo` passes it on
  to the command.
- **The direct child also gets `SIGKILL`** where the server is allowed to
  send it.

**Limits:**
- **A client that stops waiting without saying so** leaves the scan running
  until the tool's timeout. The server cannot tell. The Raven Nest client
  sends the cancellation.
- **A background scan belongs to the server, not to one call**. It runs on
  after the call that launched it returns, and stops with `cancel_scan` or
  when the server exits.
- **A process that ignores `SIGHUP` and was started by a wrapper** can
  survive. None of the wrapped tools does that.
- **Where no pseudo-terminal can be opened**, such as a container without
  `devpts`, the server logs a warning and falls back to `SIGKILL` on the
  direct child only.

## Always on

These apply to every call and ***cannot be switched off in config***.

### Tool allowlist

A binary runs ***only if its name is in `[safety] allowed_tools`***.

The check sits in the executor, the only place that starts a process. The
background scan launcher runs it too, so a refused scan never gets an ID.

### Target validation

A target must parse as one of
- an IPv4 or IPv6 address,
- a CIDR range with a valid prefix length,
- `host:port`,
- an `http` or `https` URL,
- a hostname.

Outside a URL query string ***these characters are rejected***:

```
; | & $ ` ( ) { } < > ! newline
```

Hostnames are limited to letters, digits, dots and hyphens, and a label may
not start or end with a hyphen.

That last rule is what stops a target such as `-oN/tmp/evil` from being
***read as a flag by the tool***.

### Presets, not flags

Tools take choices such as `scan_type: "service"`.

***No tool takes a raw argument string***.

### Strict schemas

Every request struct uses `deny_unknown_fields`, so ***an unknown parameter
is an error***.

Numeric fields also accept a quoted number, because small models often send
`"2"` where `2` is expected.

### Guards on free-text arguments

Values that end up as positional arguments are checked so they ***cannot be
re-read as flags***:

| Field | Rule |
|-------|------|
| nmap and masscan `ports` | digits, commas and hyphens only |
| masscan `interface` | 1 to 15 letters, digits, `.`, `_` or `-`, no leading `-` |
| masscan `router_mac` | six hex pairs split by `:` or `-` |
| hydra `service` | lowercase letters, digits and hyphens |
| hydra `form_params` | no leading `-`, no control characters |
| sqlmap `technique` | a subset of `BEUSTQ` |
| ffuf `filter_size` | digits and commas |
| NetExec username, password and hash | not empty, no leading `-`, not a path to an existing file |

### File path confinement

These paths are confined:
- wordlists for hydra, john, feroxbuster, ffuf and dnsx,
- the john hash file,
- the directory that gitleaks or trufflehog scans.

Each one ***must sit under*** one of
- `/usr/share/`,
- `/usr/lib/`,
- the configured `output_dir`.

Paths containing `..` are rejected, and so are the server's own ***audit log and
cookie file***, also through a symlink. A tool sends every line of a wordlist to
its target, so those lines would leave the machine.

A wordlist or hash file that does not exist is ***refused before launch***,
with an error that names the missing path.

**The `source_path` of `attach_evidence` has a narrower rule**, since the copy
ends up next to a report. It must be a regular file inside `output_dir` after
every symlink is resolved, so `/usr/share/` does not count. The audit log and
the cookie file are refused here too.

Files that can hold ***cracked passwords*** are also refused, by name and in any
letter case:
- names that end in `.pot` or `.potfile`, such as the `john.pot` that `run_john`
  writes to `output_dir`, and `hashcat.potfile`,
- `john.log`.

A symlink is refused if its own name or the name it leads to is one of these. ***This
is a check on the name***, so a copy under another name still passes, and so does the
output file of hashcat, which can have any name. Any other file in `output_dir` is
accepted, also one that belongs to another engagement.

**A repo scanned by gitleaks cannot run commands.** A `.git` pulled from a
target's web server is written by the target. In history mode gitleaks runs
`git log -p`, which obeys the repo's own `.git/config`, where a textconv
driver, an external diff or a `gpg.program` runs any command. The server
switches all three off with `--no-textconv`, `--no-ext-diff` and
`--no-show-signature`.

### Timeouts and process limits

**Each tool has a timeout**, 600 seconds unless you override it.

By default, these are the most that run at once:
- four synchronous tools,
- three background scans.

A model that fires many calls in parallel ***cannot start an unbounded number
of processes***.

### Startup checks

The server ***exits at startup*** if
- a config file exists and cannot be read or parsed, in versions after 0.4.2,
- a safety limit is out of range,
- a scope entry is not a valid CIDR or IP,
- Metasploit is enabled with the password still set to `changeme`.

### Identifier checks

- **Finding IDs** must be UUIDs.
- **Engagement names** are limited to letters, digits, `-`, `_` and `.`.

Neither can be used to ***walk out of the output directory***.

### Report escaping

Finding fields are escaped when a Markdown or HTML report is generated.

Text that a scanner lifted from a target ***cannot inject markup into the
report***.

## Off until you turn it on

| Feature | Default | How to enable |
|---------|---------|---------------|
| Metasploit, all six `msf_*` tools | off | `[metasploit] enabled = true` and a running `msfrpcd` |
| NetExec, `run_netexec` | off | `[netexec] enabled = true` |
| trufflehog live verification of found secrets | off | `verify: true` on the call |
| gitleaks showing secret values | off, values are redacted | `show_secrets: true` on the call |
| Running a tool through `sudo` | off in the built-in defaults | list the tool in `[safety] sudo_tools` |
| Running masscan or nmap OS detection without root or `sudo` | refused | list the tool in `[safety] raw_socket_tools`, once its binary has the `NET_RAW` file capability |
| Saving findings straight from scanner output | off | `[safety] auto_save_findings = true` |

The disabled tools ***still appear in the tool list***. Calling one returns
an error that says it is disabled.

**About `sudo_tools`:**
- the built-in defaults leave it empty,
- the `config/default.toml` in this repository lists `masscan` and `nmap`.

If you start from that file on a machine without the matching sudoers rule,
or inside the container, ***set `sudo_tools = []`***.

## Capped

The model can ask for less than these limits and ***never more***.

You set them in `[safety]`, and the server checks the range at startup.

| Tool | Limit | Default | Allowed range |
|------|-------|---------|---------------|
| sqlmap | `--level` | 2 | 1 to 5 |
| sqlmap | `--risk` | 1 | 1 to 3 |
| hydra | parallel tasks | 4 | 1 or more |
| masscan | packets per second | 1000 | 1 or more |
| john | run time | 300 s | hard maximum of 600 s |

The masscan cap also applies when masscan is started through `launch_scan`.

**Two optional cooldowns space out launches:**
- `min_exec_gap_ms` sets a gap between any two launches,
- `per_target_min_gap_ms` sets a gap per host while other hosts continue in
  parallel.

Both are ***off by default***, and both cover `http_request` as well as the
subprocess tools.

## Engagement scope

The scope is an allowlist of what you are authorised to test.

***It is off by default***. Until you enable it, the server accepts any
target that passes syntax validation.

```toml
[scope]
enabled = true
allowed_cidrs = ["10.20.0.0/16"]
allowed_domains = ["example.com"]
denied_cidrs = ["169.254.169.254/32"]
allow_localhost = true
```

**With the scope on:**

- **A target must match an allowed entry** and must not match a denied one.
  ***A deny always wins***.
- **A domain entry covers the domain and its subdomains**. `example.com`
  matches `api.example.com` and does not match `notexample.com`.
- **A CIDR target must fit entirely inside an allowed range** and must not
  overlap a denied one.
- **An IPv4-mapped IPv6 address counts as the IPv4 address inside it**, in
  targets and in your own entries. `::ffff:169.254.169.254` meets the rules
  for `169.254.169.254`, even when an IPv6 range such as `::/0` is allowed.
- **Loopback is allowed** unless you set `allow_localhost = false`.
- **The check runs in `validate_target`**, which every target-taking tool and
  the background scan launcher call.
- **`http_request` re-checks the host on every redirect hop** and ***stops at
  the first hop outside the scope***.
- **A rejection tells the model** that this is an authorisation boundary and
  that it should not retry with a reformatted target.

**Checking where a name points, `resolve = true`:**

By default the scope compares the name you pass and never looks it up. That
suits engagements scoped by name. If your scope is a set of address ranges,
set `resolve = true` so that a name inside `allowed_domains` cannot point
somewhere else, such as `meta.example.com` pointing at
`169.254.169.254`.

```toml
[scope]
enabled = true
resolve = true
allowed_cidrs = ["10.20.0.0/16"]
allowed_domains = ["example.com"]
denied_cidrs = ["169.254.169.254/32"]
```

With `resolve = true`, a hostname target goes through these steps:

1. **The name rules run first**. A name that matches `denied_domains`, or no
   `allowed_domains` entry, is refused ***without a lookup***.
2. **The server resolves the name** through the system resolver, which reads
   `/etc/hosts` and asks your configured DNS servers. The lookup has a
   3 second limit.
3. **Every address must pass the CIDR rules**. An address in `denied_cidrs`
   refuses the target. When `allowed_cidrs` is set, so does an address that
   no entry contains; when it is empty, only the deny list applies.
   ***One bad address is enough***. An IPv4-mapped IPv6 address is
   checked as the IPv4 address inside it.
4. **No answer means no**. A failed lookup, a timeout or an empty answer
   refuses the target.

Also with `resolve = true`:

- **A scope defined by name alone works too**. With `allowed_domains` and
  `denied_cidrs` but no `allowed_cidrs`, resolved addresses only have to stay
  out of the denied ranges. IP literal targets still need an `allowed_cidrs`
  entry, as before.
- **IP and CIDR targets are not looked up**. They go through the CIDR rules
  as before.
- **For a URL or `host:port`**, only the host part is resolved.
- **Loopback addresses pass** while `allow_localhost` is on, also when an
  allowed name resolves to one. `localhost` and `*.localhost` skip the domain
  lists as before, but their addresses are checked like any other name's.
- **`http_request` resolves each redirect hop** before it follows it.
- **The lookup leaves the machine**. Your DNS servers see every name that
  passes the domain rules, whether or not its addresses pass afterwards.

**Limits of the scope check:**

- **With `resolve` off, it compares the string you pass**. It ***does not
  resolve DNS***, so an allowed hostname that resolves to an address outside
  your allowed ranges still passes.
- **With `resolve` on, the tool still resolves the name itself**. The server
  checks the addresses it got, then the wrapped tool looks the name up again.
  A record that changes between the two lookups, or a resolver that answers
  differently each time, ***gets past the check***.
- **It runs once, before launch**. The server ***does not watch what a
  wrapped tool does afterwards***. A crawler or scanner that follows links or
  redirects on its own is governed by that tool's behaviour, not by this
  scope.
- **`msf_post` and `msf_sessions`** act on sessions that already exist and
  take no target, so the scope does not apply to them.
- **john, gitleaks and trufflehog** work on local files and have no network
  target.

**Source:**
- `check_scope` in `crates/raven-core/src/safety.rs`,
- the redirect policy in `crates/raven-server/src/tools/http.rs`.

## Metasploit

Metasploit is reached over RPC to an `msfrpcd` that you start yourself.

Setup is in [METASPLOIT.md](METASPLOIT.md).

**The controls:**

- **Off by default**. Every `msf_*` call returns "Metasploit is disabled"
  until you enable it.
- **No default password**. The server ***refuses to start*** if Metasploit is
  enabled and the password is `changeme`. The password is redacted from error
  messages.
- **Target validation and scope** apply to `msf_exploit` and `msf_auxiliary`.
  Extra options ***cannot set the target***. A call that names `RHOSTS`,
  `RHOST` or `RPORT` in `options` is refused, whatever the letter case, and
  `msf_exploit` refuses `PAYLOAD`, `LHOST` and `LPORT` there too.
- **Module blocklist**. `blocked_modules` matches whole path segments, so
  `exploit/foo` blocks `exploit/foo` and `exploit/foo/bar` and leaves
  `exploit/foobar` alone. The list is ***empty by default***, so nothing is
  blocked until you add entries.
- **Approval before an exploit**. With a client that supports MCP
  elicitation, `msf_exploit` asks the person for a yes and runs only on an
  explicit approval. The prompt lists every value the request sends to
  Metasploit, each entry in `options` included. Otherwise the first call returns the plan and ***runs
  nothing***, and a second call with every parameter unchanged runs it, if it
  comes within two minutes. After that the call counts as a first call
  again.
- **Session command filter**. `msf_sessions` refuses commands that start with
  `rm`, `del`, `format`, `mkfs`, `dd`, `shutdown`, `reboot`, `halt`,
  `poweroff` or `upload`.
- **TLS**. Certificate checks are skipped ***only when `msfrpcd` is on
  localhost***.

**Be clear about what two of these are worth:**

- **The two-call fallback is made by the same model that made the first
  call**. It forces the model to state the plan before acting, and it gives a
  client that shows tool calls a moment where a person can stop it. It is
  ***not a human approval step***. The elicitation path above is, where the
  client supports it. If yours does not, use its own approval prompt for
  `msf_exploit`.
- **The session filter is a prefix match on the start of the command**. It
  catches the obvious accident. Anything with shell access can get around
  it, so ***treat a session as full access to the target***.

Every Metasploit call is ***written to the audit log*** with its module,
target and options, credentials redacted. See
[Audit log](#audit-log).

## NetExec

`run_netexec` exists for one job, which is checking a credential and reading
back what it can see.

**Once enabled it still refuses anything else:**

- **Eight read-only actions**: `auth`, `shares`, `users`, `groups`,
  `loggedon`, `sessions`, `disks` and `pass-pol`. There is ***no path to
  command execution, modules or credential dumping***.
- **One host per call**. CIDR ranges, dash ranges, lists and target files are
  rejected.
- **One username with one password or one hash**. A value that points at an
  existing file is rejected, because NetExec would read it as a list.

The tool is marked destructive in its MCP annotations because ***failed
logins can lock accounts***.

## Audit log

The server appends one JSON line per call to `{output_dir}/audit.log`, mode
`0600`. A scan that ran, then a call that was refused:

```json
{"args":["-T4","-F","-oX","-","10.20.0.5"],"bytes_out":1893,"duration_ms":4212,"exit_code":0,"job_id":null,"outcome":"completed","quality":"Complete","reason":null,"success":true,"sudo":false,"target":"10.20.0.5","tool":"nmap","ts":"2026-11-27T19:23:18.004512331+00:00"}
{"args":[],"bytes_out":0,"duration_ms":0,"exit_code":null,"job_id":null,"outcome":"rejected","quality":null,"reason":"tool not allowed: masscan","success":false,"sudo":false,"target":"10.20.0.5","tool":"run_masscan","ts":"2026-11-27T19:24:02.118390514+00:00"}
```

Every line has the same keys. A key that does not apply is `null`, `false`
or `0`.

**`outcome` says how the call ended:**

| Value | Meaning |
|---|---|
| `completed` | The process ran and exited, whatever its exit code, or an RPC or findings call returned without error |
| `timeout` | The process was killed at its timeout |
| `spawn_failed` | The process could not be started, usually a missing binary |
| `cancelled` | The call was dropped while the process ran: by `cancel_scan`, by the client cancelling the call, or by the client disconnecting |
| `rejected` | The call was refused before anything ran. `reason` says why |
| `failed` | A Metasploit RPC call or a findings write returned an error. `reason` says why |

**Replaced with `<redacted>`:**
- values that follow credential flags such as `--cookie`, `--password`, `-H`
  and `--api-token`,
- any argument that contains `password=`, `token=`, `key=`, `cookie:`,
  `cookie=` and similar markers. Metasploit options are written as
  `KEY=VALUE`, so `SMBPass=...` or `API_KEY=...` is caught by the same rule,
- a `target` or `reason` that contains one of those markers.

The target is kept otherwise.

**What is logged:**

- **Every subprocess the executor started**, including background scans and
  `ping_target`, whether it completed, timed out, failed to start or was
  cancelled.
- **Every call refused before launch**, such as an out-of-scope target, a
  target with a shell metacharacter, a tool missing from the allowlist,
  Metasploit or NetExec while switched off, or arguments that do not parse.
  These are written once, where the server routes the call, so `tool` is the
  MCP tool name, such as `run_masscan`, not the binary.
- **Every `http_request` that got a response**.
- **Every Metasploit call**, with the module, the target and the options. An
  `msf_exploit` or `msf_post` launch also carries the `job_id` msfrpcd gave
  it. The line is written when the launch returns, so `completed` means
  msfrpcd accepted the job, not that the exploit worked. `msf_sessions`
  records the session ID and the command sent to it.
- **Saving and deleting findings, changing a severity or a status, attaching
  evidence, and generating reports**, with the finding ID, the name of the
  attached file or the report path. Finding descriptions, evidence and
  override reasons are not copied into the log.

**What is not logged:**

- **An `http_request` that failed before a response**, such as a refused
  connection or a timeout.
- **The first `msf_exploit` call** when confirmation is on. It returns the
  plan and runs nothing.
- **A call turned away for capacity**, such as a full background scan queue,
  or a scan tool held back by the exhausted context budget.
- **A call cancelled while it waited for its launch slot**, before a process
  started.

**Good to know:**

- **The log is best effort**. A failed write is reported on stderr and does
  not fail the tool call.
- **The file rotates at 16 MB** and keeps one older generation.
- **Session commands are only redacted by the markers above**. A password
  typed into an `msf_sessions` command without one of them is written as is.
- **It is an ordinary file** owned by the user that runs the server, so
  ***that user can edit it***. If you need a tamper-evident record, ship it
  somewhere else.

## Files on disk

Everything the server keeps lives under `output_dir`:

| Path | Contents |
|------|----------|
| `audit.log` | the audit log |
| `findings/` | one JSON file per finding |
| `evidence/{finding_id}/` | files attached to a finding, removed with it |
| `targets/` | one JSON file per discovered host |
| `scans/` | output and metadata of background scans |
| `report-*.md` and other formats | generated reports |
| `session_cookies.json` | the `http_request` cookie jar |
| `engagements/{name}/` | findings, evidence, targets and reports for a named engagement |

**File modes:**
- `output_dir`, `findings/`, `evidence/`, `targets/`, `scans/` and `engagements/` with
  each engagement's own directories are created with mode `0700`,
- findings, evidence files, target records, reports, scan files, the cookie file and the
  audit log are written with mode `0600`. A file an older version left with a
  looser mode is set back to `0600` when it is next written.

A directory's mode is set when it is created. ***An existing directory keeps
whatever mode it had***. At startup the server logs a warning on stderr when
group or other can access `output_dir`.

**An evidence file can hold what the target sent**. Reports link to it and
never embed it. An HTML file runs its scripts when you open it in a browser, so
***look at one in a text editor*** if you do not trust it.

**The default `output_dir` is `/tmp/raven-nest`**. `/tmp` is shared with every
user on the machine and is usually cleared on reboot.

For real work, ***point `output_dir` at a directory you own***.

## What this does not protect you from

- **A model that picks the wrong legitimate action**. With the scope off,
  the model can ***scan any host it can name***. With the scope on, it can
  still run every allowed tool against every host in scope.
- **Prompt injection in scan output**. A page or banner on the target can
  contain text aimed at the model. The server limits what any tool call can
  do, and it ***does not inspect tool output for instructions***.
- **What the wrapped tools do**. They are the stock binaries. sqlmap, hydra
  and nuclei can ***change or disrupt a target*** while working exactly as
  designed. The MCP annotations mark only `msf_exploit`, `msf_post` and
  `run_netexec` as destructive, and those annotations are hints to the
  client, not controls.
- **A hostile local user**. The server trusts its config file and its own
  user account.
- **Bugs**. This is pre-1.0 software written by one person and it has ***not
  had an outside security audit***. If you find a way past any control on
  this page, please report it as described in [SECURITY.md](../SECURITY.md).

## Hardening checklist

1. **Turn on `[scope]`** and list ***only what the contract covers***.
2. **Trim `allowed_tools`** to what the engagement needs.
3. **Move `output_dir`** off `/tmp`.
4. **Leave Metasploit and NetExec off** unless the engagement calls for them.
5. **Keep your MCP client's approval prompt on** for the destructive tools.
6. **Read the first lines of the server's stderr log** and confirm it says
   `config loaded from` followed by your file. In version 0.4.2 and earlier,
   a file named in `RAVEN_CONFIG` that is missing or does not parse is
   skipped with a warning, and the server carries on with the next config it
   finds, which may be ***the built-in defaults with the scope off***. Later
   versions refuse to start.
7. **Copy `audit.log` out** when the engagement ends.
